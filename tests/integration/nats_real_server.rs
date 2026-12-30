//! Real NATS server integration tests — no protocol simulator.
//!
//! Bead: br-asupersync-shyxh0
//!
//! Run with:
//!     rch exec -- env REAL_NATS_TESTS=true NATS_URL=nats://127.0.0.1:4222 CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_nats_real_server cargo test --test nats_real_server -- --nocapture
//!
//! Behavior:
//! - If `NATS_TEST_URL` or `NATS_URL` is set, connect to that broker after
//!   localhost / production safety checks.
//! - Otherwise, if `nats-server` is available on `PATH` (or via
//!   `NATS_SERVER_BIN`), auto-start a local `nats-server` fixture.
//! - `NATS_SERVER_BIN=pinned` downloads the pinned release and checks its digest.
//! - If neither is available, the tests skip cleanly.
//!
//! Production safety guards block:
//!  * `NODE_ENV=production`
//!  * URLs containing `prod` or `production`
//!  * non-localhost hosts unless `ALLOW_NON_LOCALHOST_NATS=true`

#![cfg(test)]
#![allow(clippy::pedantic, clippy::nursery, clippy::print_stderr)]

use asupersync::cx::Cx;
use asupersync::messaging::nats::{Message, NatsClient, NatsConfig, NatsError};
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::timeout;

use std::future::Future;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "nats_server_binary.rs"]
mod nats_server_binary;

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct RealNatsConfig {
    external_url: Option<String>,
    nats_server_bin: Option<String>,
    enabled: bool,
    reason: Option<String>,
}

impl RealNatsConfig {
    fn from_env() -> Self {
        let external_url = std::env::var("NATS_TEST_URL")
            .ok()
            .or_else(|| std::env::var("NATS_URL").ok());
        let toggle = std::env::var("REAL_NATS_TESTS").unwrap_or_default() == "true";
        let allow_remote = std::env::var("ALLOW_NON_LOCALHOST_NATS").unwrap_or_default() == "true";
        let node_env = std::env::var("NODE_ENV").unwrap_or_default();
        let nats_server_bin = resolve_nats_server_bin();

        let reason = if !toggle {
            Some("REAL_NATS_TESTS not set to 'true' — running unit-only".to_string())
        } else if node_env == "production" {
            Some("BLOCKED: NODE_ENV=production".to_string())
        } else if let Some(url) = &external_url {
            let url_lc = url.to_ascii_lowercase();
            let host_looks_local = url_lc.contains("://127.0.0.1")
                || url_lc.contains("://localhost")
                || url_lc.contains("://[::1]");
            let looks_prod = url_lc.contains("prod") || url_lc.contains("production");

            if looks_prod {
                Some(format!("BLOCKED: NATS URL looks like production: {url}"))
            } else if !host_looks_local && !allow_remote {
                Some(format!(
                    "BLOCKED: non-localhost NATS URL without ALLOW_NON_LOCALHOST_NATS=true: {url}"
                ))
            } else {
                None
            }
        } else if nats_server_bin.is_none() {
            Some(
                "REAL_NATS_TESTS=true but neither NATS_TEST_URL/NATS_URL nor nats-server binary is available"
                    .to_string(),
            )
        } else {
            None
        };

        Self {
            external_url,
            nats_server_bin,
            enabled: toggle && reason.is_none(),
            reason,
        }
    }
}

struct NatsTestLogger {
    suite: &'static str,
    test: &'static str,
    start: Instant,
    phase_count: AtomicU32,
}

impl NatsTestLogger {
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

struct LocalNatsServer {
    child: Child,
    url: String,
}

impl LocalNatsServer {
    fn start(bin: &str, log: &NatsTestLogger) -> Result<Self, String> {
        let port = reserve_local_port()?;
        let mut child = Command::new(bin)
            .args(["-a", "127.0.0.1", "-p", &port.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {bin}: {e}"))?;

        wait_for_local_server(&mut child, port)?;
        let url = format!("nats://127.0.0.1:{port}");
        log.line(
            "server_ready",
            &[("url", url.clone()), ("binary", bin.to_string())],
        );

        Ok(Self { child, url })
    }
}

impl Drop for LocalNatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn resolve_nats_server_bin() -> Option<String> {
    if let Ok(bin) = std::env::var("NATS_SERVER_BIN") {
        if bin == "pinned" {
            return Some(nats_server_binary::pinned().to_string());
        }
        if command_reports_version(&bin) {
            return Some(bin);
        }
        return None;
    }

    let default = "nats-server";
    if command_reports_version(default) {
        Some(default.to_string())
    } else {
        None
    }
}

fn command_reports_version(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn reserve_local_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind local port: {e}"))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|e| format!("local_addr for reserved port: {e}"))
}

fn wait_for_local_server(child: &mut Child, port: u16) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let addr = format!("127.0.0.1:{port}");

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("poll nats-server status: {e}"))?
        {
            let mut stderr_text = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut stderr_text);
            }
            return Err(format!(
                "nats-server exited early with {status}: {}",
                stderr_text.trim()
            ));
        }

        if TcpStream::connect(&addr).is_ok() {
            thread::sleep(Duration::from_millis(100));
            return Ok(());
        }

        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for nats-server on {addr}"));
        }

        thread::sleep(Duration::from_millis(50));
    }
}

fn skip_if_disabled(cfg: &RealNatsConfig, test_name: &str) -> bool {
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

fn start_local_nats_server(
    cfg: &RealNatsConfig,
    log: &NatsTestLogger,
) -> Result<Option<LocalNatsServer>, String> {
    if cfg.external_url.is_some() {
        return Ok(None);
    }

    let bin = cfg
        .nats_server_bin
        .as_deref()
        .ok_or_else(|| "enabled config without nats-server binary".to_string())?;
    LocalNatsServer::start(bin, log).map(Some)
}

fn active_nats_url(cfg: &RealNatsConfig, local_server: Option<&LocalNatsServer>) -> String {
    local_server.map_or_else(
        || {
            cfg.external_url
                .clone()
                .expect("external URL exists when no local server is started")
        },
        |server| server.url.clone(),
    )
}

fn unique_subject(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("asupersync.{prefix}.{ts}.{seq}")
}

fn spawn_runtime_task<F, T>(name: &'static str, task: F) -> thread::JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let runtime = RuntimeBuilder::new()
                .worker_threads(1)
                .build()
                .expect("build runtime");
            runtime.block_on(runtime.handle().spawn(task))
        })
        .expect("spawn runtime thread")
}

#[test]
fn nats_real_pub_sub_roundtrip() {
    let cfg = RealNatsConfig::from_env();
    if skip_if_disabled(&cfg, "nats_real_pub_sub_roundtrip") {
        return;
    }

    let log = NatsTestLogger::new("nats_real", "nats_real_pub_sub_roundtrip");
    let local_server = start_local_nats_server(&cfg, &log).expect("start local nats-server");
    let active_url = active_nats_url(&cfg, local_server.as_ref());
    let subject = unique_subject("pubsub");
    let payload = b"hello-from-live-nats".to_vec();

    let (ready_tx, ready_rx) = mpsc::channel();
    let url = active_url.clone();
    let subject_for_sub = subject.clone();
    let subscriber = spawn_runtime_task("nats-real-subscriber", async move {
        let cx = Cx::current().expect("runtime task context");
        let mut client = NatsClient::connect(&cx, &url)
            .await
            .expect("connect subscriber");
        let mut sub = client
            .subscribe(&cx, &subject_for_sub)
            .await
            .expect("subscribe");
        ready_tx.send(()).expect("signal ready");
        client.process(&cx).await.expect("process subscription");
        let message = sub
            .next(&cx)
            .await
            .expect("next result")
            .expect("next message");
        client
            .unsubscribe(&cx, sub.sid())
            .await
            .expect("unsubscribe");
        client.close(&cx).await.expect("close subscriber");
        message
    });

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("subscriber ready");

    let url = active_url.clone();
    let subject_for_pub = subject.clone();
    let payload_for_pub = payload.clone();
    let publisher = spawn_runtime_task("nats-real-publisher", async move {
        let cx = Cx::current().expect("runtime task context");
        let mut client = NatsClient::connect(&cx, &url)
            .await
            .expect("connect publisher");
        client
            .publish(&cx, &subject_for_pub, &payload_for_pub)
            .await
            .expect("publish");
        client.close(&cx).await.expect("close publisher");
    });

    log.phase("join");
    publisher.join().expect("publisher thread");
    let message = subscriber.join().expect("subscriber thread");
    assert_eq!(message.subject, subject);
    assert_eq!(message.payload, payload);
    log.end("pass");
}

#[test]
fn nats_real_request_reply_roundtrip() {
    let cfg = RealNatsConfig::from_env();
    if skip_if_disabled(&cfg, "nats_real_request_reply_roundtrip") {
        return;
    }

    let log = NatsTestLogger::new("nats_real", "nats_real_request_reply_roundtrip");
    let local_server = start_local_nats_server(&cfg, &log).expect("start local nats-server");
    let active_url = active_nats_url(&cfg, local_server.as_ref());
    let subject = unique_subject("request");
    let payload = b"ping-live-nats".to_vec();

    let (ready_tx, ready_rx) = mpsc::channel();
    let url = active_url.clone();
    let subject_for_responder = subject.clone();
    let responder = spawn_runtime_task("nats-real-responder", async move {
        let cx = Cx::current().expect("runtime task context");
        let mut client = NatsClient::connect(&cx, &url)
            .await
            .expect("connect responder");
        let mut sub = client
            .subscribe(&cx, &subject_for_responder)
            .await
            .expect("subscribe responder");
        ready_tx.send(()).expect("signal ready");
        client.process(&cx).await.expect("process request");
        let request = sub
            .next(&cx)
            .await
            .expect("request next result")
            .expect("request message");
        let reply_to = request.reply_to.expect("reply subject");
        client
            .publish(&cx, &reply_to, &request.payload)
            .await
            .expect("publish reply");
        client
            .unsubscribe(&cx, sub.sid())
            .await
            .expect("unsubscribe responder");
        client.close(&cx).await.expect("close responder");
    });

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("responder ready");

    let url = active_url.clone();
    let subject_for_request = subject.clone();
    let payload_for_request = payload.clone();
    let response = spawn_runtime_task("nats-real-requester", async move {
        let cx = Cx::current().expect("runtime task context");
        let mut client = NatsClient::connect(&cx, &url)
            .await
            .expect("connect requester");
        let response = client
            .request(&cx, &subject_for_request, &payload_for_request)
            .await
            .expect("request");
        client.close(&cx).await.expect("close requester");
        response
    })
    .join()
    .expect("requester thread");

    responder.join().expect("responder thread");
    assert!(
        response.subject.starts_with("_INBOX."),
        "request replies must arrive on the generated inbox subject, got {}",
        response.subject
    );
    assert_eq!(response.payload, payload);
    log.end("pass");
}

#[test]
fn nats_real_queue_group_single_delivery() {
    let cfg = RealNatsConfig::from_env();
    if skip_if_disabled(&cfg, "nats_real_queue_group_single_delivery") {
        return;
    }

    let log = NatsTestLogger::new("nats_real", "nats_real_queue_group_single_delivery");
    let local_server = start_local_nats_server(&cfg, &log).expect("start local nats-server");
    let active_url = active_nats_url(&cfg, local_server.as_ref());
    let subject = unique_subject("queue");
    let queue = unique_subject("workers");
    let payload = b"queue-work-item".to_vec();

    let (ready_tx, ready_rx) = mpsc::channel();

    let spawn_worker = |name: &'static str| {
        let url = active_url.clone();
        let subject = subject.clone();
        let queue = queue.clone();
        let ready_tx = ready_tx.clone();
        spawn_runtime_task(name, async move {
            let cx = Cx::current().expect("runtime task context");
            let mut client = NatsClient::connect(&cx, &url)
                .await
                .expect("connect worker");
            let mut sub = client
                .queue_subscribe(&cx, &subject, &queue)
                .await
                .expect("queue subscribe");
            ready_tx.send(()).expect("worker ready");

            let received = match timeout(cx.now(), Duration::from_millis(750), async {
                client.process(&cx).await?;
                sub.next(&cx).await
            })
            .await
            {
                Ok(Ok(Some(message))) => Ok(Some(message)),
                Ok(Ok(None)) | Err(_) => Ok(None),
                Ok(Err(err)) => Err(err.to_string()),
            };

            if received.as_ref().ok().and_then(Option::as_ref).is_some() {
                client
                    .unsubscribe(&cx, sub.sid())
                    .await
                    .expect("unsubscribe worker");
            }
            let _ = client.close(&cx).await;
            received
        })
    };

    let worker_a = spawn_worker("nats-real-queue-a");
    let worker_b = spawn_worker("nats-real-queue-b");

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker a ready");
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker b ready");

    let url = active_url.clone();
    let subject_for_pub = subject.clone();
    let payload_for_pub = payload.clone();
    let publisher = spawn_runtime_task("nats-real-queue-publisher", async move {
        let cx = Cx::current().expect("runtime task context");
        let mut client = NatsClient::connect(&cx, &url)
            .await
            .expect("connect publisher");
        client
            .publish(&cx, &subject_for_pub, &payload_for_pub)
            .await
            .expect("publish queue message");
        client.close(&cx).await.expect("close publisher");
    });

    publisher.join().expect("publisher thread");
    let result_a = worker_a.join().expect("worker a thread");
    let result_b = worker_b.join().expect("worker b thread");
    let result_a = result_a.expect("worker a receive result");
    let result_b = result_b.expect("worker b receive result");

    let delivered = [result_a.as_ref(), result_b.as_ref()]
        .into_iter()
        .flatten()
        .collect::<Vec<&Message>>();
    assert_eq!(
        delivered.len(),
        1,
        "queue group must deliver to exactly one worker"
    );
    assert_eq!(delivered[0].payload, payload);
    assert_eq!(delivered[0].subject, subject);
    log.end("pass");
}

/// `request` against a subject with no subscribers must surface the server's
/// `NATS/1.0 503 No Responders` status header as `NatsError::Server` rather
/// than silently timing out.
///
/// asupersync advertises `headers:true` and `no_responders:true` in CONNECT
/// (src/messaging/nats.rs:1389-1393), so a 2.x+ `nats-server` answers any
/// inbox-style request to an unsubscribed subject with an HMSG status frame.
/// The HMSG parser changes from br-asupersync-6xjxd7 made
/// `reply_status_error` accept both the inline-status-line form
/// (`NATS/1.0 503 No Responders\r\n\r\n`) and the separate-`Status:`-header
/// form. Both unit tests for the parser use scripted TCP listeners; this is the
/// roundtrip proof that asupersync's `NatsClient::request` correctly drives
/// the no-responders path against an actual `nats-server`.
#[test]
fn nats_real_request_no_responders_surfaces_503_status_error() {
    let cfg = RealNatsConfig::from_env();
    if skip_if_disabled(
        &cfg,
        "nats_real_request_no_responders_surfaces_503_status_error",
    ) {
        return;
    }

    let log = NatsTestLogger::new(
        "nats_real",
        "nats_real_request_no_responders_surfaces_503_status_error",
    );
    let local_server = start_local_nats_server(&cfg, &log).expect("start local nats-server");
    let active_url = active_nats_url(&cfg, local_server.as_ref());
    // No responder is ever registered for this subject — the request must
    // surface the 503 from the server, not time out.
    let subject = unique_subject("no-responders");
    let payload = b"unanswered-request".to_vec();

    log.phase("connect_and_request");
    let url = active_url.clone();
    let subject_for_request = subject.clone();
    let result = spawn_runtime_task("nats-real-no-responders-requester", async move {
        let cx = Cx::current().expect("runtime task context");
        // Tight per-request timeout: the server replies with 503 immediately,
        // so 2s is generous. If we ever fall off the no-responders path the
        // test fails fast with NatsError::Io(TimedOut) rather than hanging.
        let mut client = NatsClient::connect_with_config(
            &cx,
            NatsConfig {
                request_timeout: Duration::from_secs(2),
                ..NatsConfig::from_url(&url).expect("parse NATS URL")
            },
        )
        .await
        .expect("connect requester");
        let outcome = client.request(&cx, &subject_for_request, &payload).await;
        let _ = client.close(&cx).await;
        outcome
    })
    .join()
    .expect("requester thread");

    log.phase("assert_status_error");
    let err = match result {
        Ok(message) => panic!(
            "request to unsubscribed subject {subject} unexpectedly succeeded with reply on {} ({} bytes)",
            message.subject,
            message.payload.len()
        ),
        Err(err) => err,
    };

    let server_message = match err {
        NatsError::Server(message) => message,
        other => panic!("expected NatsError::Server with no-responders status info, got {other:?}"),
    };

    assert!(
        server_message.contains("503"),
        "server error must surface the 503 status code, got {server_message:?}"
    );
    let lc = server_message.to_ascii_lowercase();
    assert!(
        lc.contains("no responders") || lc.contains("noresponders"),
        "server error must surface the 'No Responders' description, got {server_message:?}"
    );

    log.end("pass");
}

/// Companion row `E2E-SVC-10` of `asupersync-bi2462.204.1`, against a real `nats-server`.
///
/// A client that was connected with a `Cx` without a spawn gateway has no connection supervisor and
/// works on its socket itself. Its caller gives up requests whose answer is about to come, by a
/// cancellation or by the deadline of its `Cx`. The server has to see one connection all the time and
/// no subscription at the end, and a late answer must not reach the next caller.
mod bi2462_204_1_given_up_requests_e2e {
    use super::nats_server_binary;
    use asupersync::cx::Cx;
    use asupersync::messaging::jetstream::{
        AckPolicy, ConsumerConfig, JetStreamContext, JsError, JsMessage, StorageType, StreamConfig,
    };
    use asupersync::messaging::nats::{NatsClient, NatsConfig, NatsError};
    use asupersync::runtime::{RuntimeBuilder, RuntimeHandle};
    use asupersync::types::{Budget, CancelKind};
    use serde_json::Value;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    const NAME: &str = "svc10";
    const REQUESTS: usize = 1_000;
    const CONFIRMATIONS: usize = 100;
    /// How long a caller waits that gives up by its deadline.
    const PATIENCE: Duration = Duration::from_millis(250);
    /// Bounds a failed run. No result depends on it.
    const LIMIT: Duration = Duration::from_secs(20);

    struct Server {
        process: Child,
        directory: tempfile::TempDir,
        port: u16,
        monitoring: u16,
    }

    /// What the server says about a connection.
    #[derive(Clone, Copy, Default, PartialEq)]
    struct Connection {
        id: u64,
        subscriptions: u64,
        /// Messages that the server has sent to the client.
        delivered: u64,
    }

    /// The ports that the server has taken. It writes them down as soon as it listens.
    fn ports(directory: &Path) -> Option<(u16, u16)> {
        let file = std::fs::read_dir(directory)
            .ok()?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .find(|path| path.extension().is_some_and(|end| end == "ports"))?;
        let ports: Value = serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()?;
        let port = |kind: &str| ports[kind][0].as_str()?.rsplit(':').next()?.parse().ok();
        Some((port("nats")?, port("monitoring")?))
    }

    impl Server {
        fn start() -> Self {
            let binary = std::env::var("NATS_SERVER_BIN")
                .ok()
                .filter(|binary| binary != "pinned")
                .unwrap_or_else(|| nats_server_binary::pinned().to_owned());
            let directory = tempfile::tempdir().expect("directory of the server");
            let log = directory.path().join("server.log");
            let mut process = Command::new(binary)
                .args(["-a", "127.0.0.1", "-p", "-1", "-m", "-1", "-js", "-sd"])
                .arg(directory.path().join("store"))
                .arg("--ports_file_dir")
                .arg(directory.path())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).expect("log of the server"))
                .spawn()
                .expect("start nats-server");
            let started = Instant::now();
            let (port, monitoring) = loop {
                if let Some(ports) = ports(directory.path()) {
                    break ports;
                }
                let ended = process.try_wait().expect("state of the server").is_some();
                if ended || started.elapsed() > LIMIT {
                    let _ = process.kill();
                    let _ = process.wait();
                    let log = std::fs::read_to_string(&log).unwrap_or_default();
                    panic!("nats-server does not listen: {log}");
                }
                thread::sleep(Duration::from_millis(20));
            };
            Self {
                process,
                directory,
                port,
                monitoring,
            }
        }

        /// The open connection of the client `NAME`.
        fn connection(&self) -> Option<Connection> {
            let mut stream =
                TcpStream::connect(("127.0.0.1", self.monitoring)).expect("monitoring port");
            stream
                .set_read_timeout(Some(LIMIT))
                .expect("limit for the server's report");
            stream
                .write_all(b"GET /connz HTTP/1.0\r\n\r\n")
                .expect("ask for the connections");
            let mut answer = String::new();
            stream
                .read_to_string(&mut answer)
                .expect("list of connections");
            let (_, body) = answer.split_once("\r\n\r\n").expect("body of the report");
            let report: Value = serde_json::from_str(body).expect("report of the server");
            let mut ours = report["connections"]
                .as_array()
                .expect("list of connections")
                .iter()
                .filter(|connection| connection["name"] == NAME);
            let connection = ours.next()?;
            assert!(ours.next().is_none(), "the client has two connections");
            let number = |field: &str| connection[field].as_u64().expect("number in the report");
            Some(Connection {
                id: number("cid"),
                subscriptions: number("subscriptions"),
                delivered: number("out_msgs"),
            })
        }

        /// Waits until the server is as expected. Nothing answers an `UNSUB` or the end of a connection.
        fn settles(
            &self,
            expected: &str,
            settled: impl Fn(Option<Connection>) -> bool,
        ) -> Result<Connection, String> {
            let started = Instant::now();
            loop {
                let connection = self.connection();
                if settled(connection) {
                    return Ok(connection.unwrap_or_default());
                }
                if started.elapsed() > LIMIT {
                    let seen = connection.map(|seen| (seen.id, seen.subscriptions));
                    return Err(format!(
                        "the server does not have {expected}, but (id, subscriptions) {seen:?}"
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    /// The other side of the requests. It speaks the protocol without any code of this crate.
    struct Peer {
        reader: BufReader<TcpStream>,
        writer: TcpStream,
        version: String,
    }

    struct Taken {
        reply: Option<String>,
        payload: String,
    }

    impl Peer {
        fn connect(server: &Server) -> Self {
            let writer = TcpStream::connect(("127.0.0.1", server.port)).expect("connect a peer");
            writer.set_nodelay(true).expect("a peer without delay");
            let mut reader = BufReader::new(writer.try_clone().expect("second handle of a peer"));
            let mut info = String::new();
            reader.read_line(&mut info).expect("greeting of the server");
            let info: Value = serde_json::from_str(info.trim_start_matches("INFO ").trim())
                .expect("greeting of the server");
            let mut peer = Self {
                reader,
                writer,
                version: info["version"].as_str().unwrap_or("unknown").to_owned(),
            };
            peer.send("CONNECT {\"verbose\":false,\"name\":\"peer\"}\r\n");
            peer.flush();
            peer
        }

        fn send(&mut self, text: &str) {
            // The server may be gone when a test has failed.
            let _ = self.writer.write_all(text.as_bytes());
        }

        /// Returns when the server has worked off everything that this peer has sent.
        fn flush(&mut self) {
            self.send("PING\r\n");
            let mut line = String::new();
            while line != "PONG\r\n" {
                line.clear();
                if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
            }
        }

        fn publish(&mut self, subject: &str, payload: &str) {
            self.send(&format!("PUB {subject} {}\r\n{payload}\r\n", payload.len()));
        }

        /// The next message, or `None` at the end of the connection.
        fn next(&mut self) -> Option<Taken> {
            loop {
                let mut line = String::new();
                if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return None;
                }
                if line == "PING\r\n" {
                    self.send("PONG\r\n");
                }
                let words: Vec<&str> = line.split_ascii_whitespace().collect();
                // `MSG subject subscription [reply] size`
                if words[0] != "MSG" {
                    continue;
                }
                let size: usize = words[words.len() - 1].parse().expect("size of a message");
                let mut payload = vec![0; size + 2];
                self.reader.read_exact(&mut payload).ok()?;
                payload.truncate(size);
                return Some(Taken {
                    reply: (words.len() == 5).then(|| words[3].to_owned()),
                    payload: String::from_utf8_lossy(&payload).into_owned(),
                });
            }
        }
    }

    /// Answers a request with its payload and the number of messages published before it.
    fn answer_requests(server: &Server) {
        let mut peer = Peer::connect(server);
        peer.send("SUB svc.echo 1\r\nSUB svc.after 2\r\n");
        peer.flush();
        thread::spawn(move || {
            let mut published = 0_usize;
            while let Some(message) = peer.next() {
                match message.reply {
                    Some(reply) => {
                        let answer = format!("{} after {published} messages", message.payload);
                        peer.publish(&reply, &answer);
                    }
                    None => published += 1,
                }
            }
        });
    }

    /// Runs when an answer is about to come.
    type Arrival = Box<dyn FnOnce() + Send>;

    /// Takes a request and answers it when its caller has given up.
    struct Holder {
        arrivals: mpsc::Sender<Arrival>,
        release: mpsc::Sender<()>,
        released: mpsc::Receiver<()>,
    }

    impl Holder {
        fn start(server: &Server) -> Self {
            let mut peer = Peer::connect(server);
            peer.send("SUB svc.hold 1\r\n");
            peer.flush();
            let (arrivals, expected) = mpsc::channel::<Arrival>();
            let (release, given_up) = mpsc::channel();
            let (done, released) = mpsc::channel();
            thread::spawn(move || {
                while let Ok(arrived) = expected.recv() {
                    let Some(reply) = peer.next().and_then(|request| request.reply) else {
                        return;
                    };
                    arrived();
                    if given_up.recv().is_err() {
                        return;
                    }
                    peer.publish(&reply, "too late");
                    peer.flush();
                    if done.send(()).is_err() {
                        return;
                    }
                }
            });
            Self {
                arrivals,
                release,
                released,
            }
        }

        fn answers_too_late(&self) -> Result<(), String> {
            let _ = self.release.send(());
            self.released
                .recv_timeout(LIMIT)
                .map_err(|_| "the late answer was not sent".to_owned())
        }
    }

    /// Passes the bytes of one connection on. It can hold back what the server sends, because the
    /// server confirms at once.
    struct Link {
        port: u16,
        passing: Arc<(Mutex<Passing>, Condvar)>,
        /// The client has tried to open another connection. The link closes it.
        another: Arc<AtomicBool>,
    }

    #[derive(Default)]
    struct Passing {
        bytes: Vec<u8>,
        held: bool,
        /// Runs at the first message that is held back.
        arrival: Option<Arrival>,
        ended: bool,
    }

    impl Link {
        fn start(server: &Server) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("port of the link");
            let port = listener.local_addr().expect("port of the link").port();
            let behind = server.port;
            let passing = Arc::<(Mutex<Passing>, Condvar)>::default();
            let shared = Arc::clone(&passing);
            let another = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&another);
            thread::spawn(move || {
                let Ok((client, _)) = listener.accept() else {
                    return;
                };
                thread::spawn(move || {
                    while listener.accept().is_ok() {
                        seen.store(true, Ordering::SeqCst);
                    }
                });
                let server = TcpStream::connect(("127.0.0.1", behind)).expect("server of the link");
                for stream in [&client, &server] {
                    stream.set_nodelay(true).expect("a link without delay");
                }
                let (mut from, mut to) = (
                    client.try_clone().expect("second handle of the client"),
                    server.try_clone().expect("second handle of the server"),
                );
                thread::spawn(move || {
                    let _ = io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Both);
                });
                let taking = Arc::clone(&shared);
                thread::spawn(move || Self::take(server, &taking));
                Self::pass(client, &shared);
            });
            Self {
                port,
                passing,
                another,
            }
        }

        fn take(mut server: TcpStream, (passing, changed): &(Mutex<Passing>, Condvar)) {
            let mut chunk = vec![0; 64 * 1024];
            loop {
                let size = server.read(&mut chunk).unwrap_or(0);
                let mut state = passing.lock().expect("state of the link");
                state.bytes.extend_from_slice(&chunk[..size]);
                state.ended = size == 0;
                let message = state.bytes.windows(4).any(|bytes| bytes == b"MSG ");
                let arrived = if state.held && message {
                    state.arrival.take()
                } else {
                    None
                };
                drop(state);
                changed.notify_all();
                if let Some(arrived) = arrived {
                    arrived();
                }
                if size == 0 {
                    return;
                }
            }
        }

        fn pass(mut client: TcpStream, (passing, changed): &(Mutex<Passing>, Condvar)) {
            loop {
                let state = passing.lock().expect("state of the link");
                let mut state = changed
                    .wait_while(state, |state| {
                        !state.ended && (state.held || state.bytes.is_empty())
                    })
                    .expect("state of the link");
                let bytes = std::mem::take(&mut state.bytes);
                drop(state);
                if bytes.is_empty() || client.write_all(&bytes).is_err() {
                    let _ = client.shutdown(Shutdown::Both);
                    return;
                }
            }
        }

        fn hold(&self, arrival: Arrival) {
            let mut state = self.passing.0.lock().expect("state of the link");
            state.held = true;
            state.arrival = Some(arrival);
        }

        fn release(&self) {
            self.passing.0.lock().expect("state of the link").held = false;
            self.passing.1.notify_all();
        }
    }

    /// A call that its caller gives up when the answer is about to come.
    struct Call {
        cx: Cx,
        /// The earliest end of a call that is not cancelled.
        deadline: Option<Instant>,
        arrived: mpsc::Receiver<()>,
    }

    impl Call {
        fn new(handle: &RuntimeHandle, by_deadline: bool) -> (Self, Arrival) {
            let deadline = by_deadline.then(|| Instant::now() + PATIENCE);
            let budget = if by_deadline {
                let now = handle.request_cx_with_budget(Budget::INFINITE).now();
                Budget::new().with_deadline(now + PATIENCE)
            } else {
                Budget::INFINITE
            };
            let cx = handle.request_cx_with_budget(budget);
            let cancelled = (!by_deadline).then(|| cx.clone());
            let (tell, arrived) = mpsc::channel();
            let arrival = move || {
                let _ = tell.send(());
                if let Some(cx) = cancelled {
                    cx.cancel_with(CancelKind::User, None);
                }
            };
            let call = Self {
                cx,
                deadline,
                arrived,
            };
            (call, Box::new(arrival))
        }

        /// The call ended as cancelled, when it was given up, while its answer was held back.
        fn was_given_up(&self, error: Option<&NatsError>) -> Result<(), String> {
            let ended = Instant::now();
            if !matches!(error, Some(NatsError::Cancelled)) {
                return Err(format!("a call that was given up ended with {error:?}"));
            }
            if self.arrived.try_recv().is_err() {
                return Err("a call ended before its answer was ready".to_owned());
            }
            if self.deadline.is_some_and(|deadline| ended < deadline) {
                return Err("a call ended before its deadline".to_owned());
            }
            Ok(())
        }
    }

    /// The client publishes a message and makes a request. The answer must be the one to this request.
    async fn goes_on(client: &mut NatsClient, live: &Cx, number: usize) -> Result<(), String> {
        client
            .publish(live, "svc.after", b"message")
            .await
            .map_err(|error| format!("message {number} was not published: {error:?}"))?;
        let answer = client
            .request(live, "svc.echo", number.to_string().as_bytes())
            .await
            .map_err(|error| format!("request {number} failed: {error:?}"))?;
        let answer = String::from_utf8_lossy(&answer.payload).into_owned();
        let expected = format!("{number} after {} messages", number + 1);
        if answer == expected {
            Ok(())
        } else {
            Err(format!("{answer:?} came instead of {expected:?}"))
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        /// The `Cx` of the connection has no spawn gateway.
        Direct,
        Supervised,
    }

    struct Run<'a> {
        server: &'a Server,
        handle: RuntimeHandle,
        live: Cx,
        client: NatsClient,
        before: Connection,
        after: Connection,
        given_up: usize,
        most_subscriptions: u64,
    }

    impl<'a> Run<'a> {
        async fn connect(
            server: &'a Server,
            handle: RuntimeHandle,
            port: u16,
            mode: Mode,
        ) -> Result<Self, String> {
            let live = handle.request_cx_with_budget(Budget::INFINITE);
            let client = Self::client(&live, port, mode).await?;
            Ok(Self {
                server,
                handle,
                live,
                client,
                before: Connection::default(),
                after: Connection::default(),
                given_up: 0,
                most_subscriptions: 0,
            })
        }

        async fn client(live: &Cx, port: u16, mode: Mode) -> Result<NatsClient, String> {
            let config = NatsConfig {
                port,
                name: Some(NAME.to_owned()),
                // Another connection is a failure. It need not be tried ten times.
                max_reconnect_attempts: 1,
                ..NatsConfig::default()
            };
            let cx = match mode {
                Mode::Direct => Cx::for_testing(),
                Mode::Supervised => live.clone(),
            };
            NatsClient::connect_with_config(&cx, config)
                .await
                .map_err(|error| format!("no connection: {error:?}"))
        }

        async fn begin(&mut self) -> Result<(), String> {
            goes_on(&mut self.client, &self.live, 0).await?;
            self.before = self.no_subscription()?;
            Ok(())
        }

        fn no_subscription(&self) -> Result<Connection, String> {
            self.server
                .settles("a client without subscriptions", |seen| {
                    seen.is_some_and(|seen| seen.subscriptions == 0)
                })
        }

        /// The client works on after a call that was given up.
        async fn next(&mut self) -> Result<(), String> {
            self.given_up += 1;
            goes_on(&mut self.client, &self.live, self.given_up).await?;
            if self.given_up.is_multiple_of(50) {
                let seen = self.server.connection().ok_or("the connection is gone")?;
                self.most_subscriptions = self.most_subscriptions.max(seen.subscriptions);
            }
            Ok(())
        }

        async fn requests(&mut self, holder: &Holder) -> Result<(), String> {
            self.begin().await?;
            for number in 1..=REQUESTS {
                let (call, arrival) = Call::new(&self.handle, number.is_multiple_of(40));
                let _ = holder.arrivals.send(arrival);
                let answer = self.client.request(&call.cx, "svc.hold", b"").await;
                call.was_given_up(answer.as_ref().err())?;
                holder.answers_too_late()?;
                self.next().await?;
            }
            self.end(2 * REQUESTS)
        }

        async fn confirmations(&mut self, link: &Link) -> Result<(), String> {
            let work = self
                .work()
                .await
                .map_err(|error| format!("no messages to confirm: {error:?}"))?;
            self.begin().await?;
            for (number, message) in work.iter().enumerate() {
                let (call, arrival) = Call::new(&self.handle, number.is_multiple_of(10));
                link.hold(arrival);
                let answer = message.ack_confirmed(&mut self.client, &call.cx).await;
                link.release();
                call.was_given_up(match &answer {
                    Err(JsError::Nats(error)) => Some(error),
                    _ => None,
                })?;
                if message.is_ack_confirmed() {
                    return Err("a confirmation that was given up counts as received".to_owned());
                }
                self.next().await?;
                message
                    .ack_confirmed(&mut self.client, &self.live)
                    .await
                    .map_err(|error| format!("the second confirmation failed: {error:?}"))?;
                if !message.is_ack_confirmed() {
                    return Err("the second confirmation does not count".to_owned());
                }
            }
            // Late confirmation, answer to the request, second confirmation.
            self.end(3 * CONFIRMATIONS)?;
            self.all_confirmed()
        }

        /// Messages of a stream that this client has pulled and not confirmed.
        async fn work(&mut self) -> Result<Vec<JsMessage>, JsError> {
            let live = &self.live;
            let admin = NatsConfig {
                port: self.server.port,
                ..NatsConfig::default()
            };
            let mut admin =
                JetStreamContext::new(NatsClient::connect_with_config(live, admin).await?);
            let stream = StreamConfig::new("SVC10")
                .subjects(&["svc10.work"])
                .storage(StorageType::Memory);
            admin.create_stream(live, stream).await?;
            for _ in 0..CONFIRMATIONS {
                admin.publish(live, "svc10.work", b"work").await?;
            }
            // Nothing is delivered a second time while the test runs.
            let consumer = ConsumerConfig::new("worker")
                .ack_policy(AckPolicy::Explicit)
                .ack_wait(Duration::from_secs(3_600));
            let consumer = admin.create_consumer(live, "SVC10", consumer).await?;
            let mut work = Vec::new();
            while work.len() < CONFIRMATIONS {
                let missing = CONFIRMATIONS - work.len();
                let pulled = consumer
                    .pull_paced_with_timeout(&mut self.client, live, missing, LIMIT)
                    .await?;
                if pulled.is_empty() {
                    break;
                }
                work.extend(pulled);
            }
            assert_eq!(work.len(), CONFIRMATIONS, "messages of the stream");
            Ok(work)
        }

        /// The stream agrees: every message is confirmed, none was delivered again.
        fn all_confirmed(&self) -> Result<(), String> {
            let mut peer = Peer::connect(self.server);
            peer.send("SUB svc.info 1\r\n");
            peer.send("PUB $JS.API.CONSUMER.INFO.SVC10.worker svc.info 0\r\n\r\n");
            let info = peer.next().ok_or("no report about the consumer")?.payload;
            let info: Value = serde_json::from_str(&info).map_err(|error| error.to_string())?;
            let confirmed = info["ack_floor"]["stream_seq"] == CONFIRMATIONS
                && info["num_ack_pending"] == 0
                && info["num_redelivered"] == 0;
            if confirmed {
                Ok(())
            } else {
                Err(format!("not every message is confirmed: {info}"))
            }
        }

        /// One connection all the time, no subscription left, and nothing remains after `close`.
        fn end(&mut self, answers: usize) -> Result<(), String> {
            self.after = self.no_subscription()?;
            if self.after.id != self.before.id {
                return Err("the client has another connection".to_owned());
            }
            if self.most_subscriptions > 1 {
                return Err("subscriptions of given up calls pile up".to_owned());
            }
            // Otherwise no late answer has put the client to the test. A supervisor may be quick enough to
            // end the subscription before the answer.
            let delivered = self.after.delivered - self.before.delivered;
            if delivered > answers as u64 {
                return Err(format!("{delivered} messages instead of {answers}"));
            }
            Ok(())
        }

        /// The control: a closed connection is gone, and the next one has another id.
        async fn close(&mut self, mode: Mode) -> Result<(), String> {
            let closed = self.client.close(&self.live).await;
            closed.map_err(|error| format!("the client was not closed: {error:?}"))?;
            self.server
                .settles("no connection of the client", |seen| seen.is_none())?;
            let mut client = Self::client(&self.live, self.server.port, mode).await?;
            let next = self
                .server
                .settles("a new connection", |seen| seen.is_some())?;
            if next.id == self.before.id {
                return Err("a new connection has the id of the closed one".to_owned());
            }
            let closed = client.close(&self.live).await;
            closed.map_err(|error| format!("the client was not closed: {error:?}"))
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Calls {
        Requests,
        Confirmations,
    }

    fn row(calls: Calls, mode: Mode) -> Result<(), String> {
        let started = Instant::now();
        let step = match (calls, mode) {
            (Calls::Requests, Mode::Direct) => "direct client gives up requests",
            (Calls::Requests, Mode::Supervised) => "supervised client gives up requests",
            (Calls::Confirmations, Mode::Direct) => "direct client gives up confirmations",
            (Calls::Confirmations, Mode::Supervised) => "supervised client gives up confirmations",
        };
        let server = Server::start();
        answer_requests(&server);
        let holder = Holder::start(&server);
        let link = Link::start(&server);
        let version = Peer::connect(&server).version;
        let runtime = RuntimeBuilder::new()
            .worker_threads(2)
            .build()
            .expect("runtime of the client");
        let handle = runtime.handle();
        let (result, before, after, given_up) = runtime.block_on(async {
            let mut run = match Run::connect(&server, handle, link.port, mode).await {
                Ok(run) => run,
                Err(error) => {
                    return (Err(error), Connection::default(), Connection::default(), 0);
                }
            };
            let mut result = match calls {
                Calls::Requests => run.requests(&holder).await,
                Calls::Confirmations => run.confirmations(&link).await,
            };
            if link.another.load(Ordering::SeqCst) {
                result = Err("the client gave up its connection and opened another one".to_owned());
            }
            if result.is_ok() {
                result = run.close(mode).await;
            }
            (result, run.before, run.after, run.given_up)
        });
        let wanted = match calls {
            Calls::Requests => 2 * REQUESTS,
            Calls::Confirmations => 3 * CONFIRMATIONS,
        };
        let delivered = after.delivered.saturating_sub(before.delivered);
        // A direct client tells the server nothing before its next call, so every late answer reaches it.
        let result = result.and_then(|()| {
            if mode == Mode::Supervised || delivered == wanted as u64 {
                Ok(())
            } else {
                Err(format!(
                    "{delivered} of {wanted} answers were sent, so late ones are missing"
                ))
            }
        });
        let expected = "the same connection, no subscription left, no late answer";
        let observed = result
            .as_ref()
            .map_or_else(Clone::clone, |()| expected.to_owned());
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {}",
            serde_json::json!({
                "schema_version": 1,
                "bead_id": "asupersync-bi2462.204.1",
                "scenario_id": "E2E-SVC-10",
                "step": step,
                "commit": commit,
                "service": "nats",
                "server_version": version,
                "mode": "binary",
                "address_kind": "loopback",
                "port": server.port,
                "conn_id": before.id,
                "attempt": given_up,
                "answers_sent": delivered,
                "expected_outcome": expected,
                "observed_outcome": observed,
                "duration_ms": started.elapsed().as_millis() as u64,
            })
        );
        result.map_err(|error| {
            let log = server.directory.path().join("server.log");
            let log = std::fs::read_to_string(log).unwrap_or_default();
            format!("{step}, after {given_up} calls: {error}\n{log}")
        })
    }

    /// The supervised client is the control. It runs in any case.
    fn judge(calls: Calls) {
        let failed: Vec<String> = [Mode::Direct, Mode::Supervised]
            .into_iter()
            .filter_map(|mode| row(calls, mode).err())
            .collect();
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    #[test]
    #[ignore = "downloads the pinned nats-server unless NATS_SERVER_BIN names one"]
    fn e2e_svc10_a_client_outlives_the_requests_it_gives_up() {
        judge(Calls::Requests);
    }

    #[test]
    #[ignore = "downloads the pinned nats-server unless NATS_SERVER_BIN names one"]
    fn e2e_svc10_a_client_outlives_the_confirmations_it_gives_up() {
        judge(Calls::Confirmations);
    }
}
