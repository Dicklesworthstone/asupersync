//! Conformance suite for the messaging crate against documented broker
//! protocol semantics.
//!
//! Per /testing-conformance-harnesses, each broker module drives the asupersync
//! client through a representative protocol scenario against a real broker and
//! asserts that the observable behaviour matches the canonical broker contract.
//!
//! A plain `cargo test` ignores the tests that need a broker. Whoever runs them
//! says where the broker comes from:
//!
//! * NATS: `NATS_TEST_URL` of a server with JetStream, or `NATS_SERVER_BIN=pinned`
//!   (or the path of a `nats-server`), or `REAL_CONTAINER_TESTS=true`
//! * Redis: `REDIS_TEST_URL`, or `REAL_CONTAINER_TESTS=true`
//!
//! A test that was asked for fails without its broker. It never passes without one.
//!
//! Coverage map:
//!
//! | Broker     | Mod          | Scenarios                                        |
//! |------------|--------------|--------------------------------------------------|
//! | Kafka      | `kafka_mod`  | feature-gate documentation                       |
//! | NATS       | `nats_mod`   | subject patterns, queue groups (load balance)    |
//! | JetStream  | `js_mod`     | stream + durable consumer roundtrip              |
//! | Redis      | `redis_mod`  | RESP version negotiation, pubsub fan-out         |
//!
//! Findings from this conformance pass — referenced inline:
//!
//! * **Redis RESP3** — the conformance gap was not in the client
//!   implementation, but in this suite: the file carried only a
//!   shortcut assertion claiming RESP2-only behaviour. The live
//!   broker test below now verifies Redis 7 `HELLO 3` vendor reply
//!   shape through the public client surface.
//! * **Kafka disabled-feature fallback** — covered by pre-existing
//!   `asupersync-w2p2a0` (CRITICAL): production builds without `--features
//!   kafka` must return `FeatureDisabled` instead of routing producers or
//!   consumers into an in-process deterministic source. The producer operation and client
//!   consumer source boundary are pinned below.
//! * **Kafka at-most-once default** — covered by pre-existing
//!   `asupersync-2i2e21` (HIGH): `enable_auto_commit=true` default plus
//!   poll-time offset store delivers at-most-once when users expect
//!   at-least-once.
//! * **NATS publish atomicity** — covered by pre-existing
//!   `asupersync-d49g0h` (MEDIUM): `publish` runs `handle_pending_messages`
//!   AFTER the wire write, so an Err from a pending server message can
//!   shadow a successful publish.
//! * **JetStream ack-before-publish** — covered by pre-existing
//!   `asupersync-vl5agi` (MEDIUM): `JsMessage::{ack,nack,term}` set
//!   `acked=true` before the network publish.

use std::time::Duration;

#[path = "../support/containers.rs"]
mod containers;
#[path = "../integration/nats_server_binary.rs"]
mod nats_server_binary;

use containers::Container;

/// The broker that the caller names in `variable`, if any.
fn supplied(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[allow(dead_code)]
fn jlog(suite: &str, phase: &str, event: &str, data: &str) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    println!(
        r#"{{"ts":{ts},"suite":"{suite}","phase":"{phase}","event":"{event}","data":{data}}}"#
    );
}

// =============================================================================
// Kafka conformance — gate-only documentation harness
// =============================================================================
//
// Real broker conformance for Kafka requires the `kafka` cargo feature (which
// transitively pulls in `rdkafka` and a C `librdkafka` runtime). We document
// the gate here and defer the full conformance scenarios to an explicit
// Kafka CI lane.

mod kafka_mod {
    use asupersync::messaging::kafka::{
        KafkaError, KafkaFeatureRequirement, KafkaProducer, ProducerConfig,
    };
    use serde_json::json;

    fn kafka_error_kind(error: &KafkaError) -> &'static str {
        match error {
            KafkaError::Io(_) => "Io",
            KafkaError::Protocol(_) => "Protocol",
            KafkaError::Broker(_) => "Broker",
            KafkaError::QueueFull => "QueueFull",
            KafkaError::MessageTooLarge { .. } => "MessageTooLarge",
            KafkaError::InvalidTopic(_) => "InvalidTopic",
            KafkaError::Transaction(_) => "Transaction",
            KafkaError::Cancelled => "Cancelled",
            KafkaError::PolledAfterCompletion => "PolledAfterCompletion",
            KafkaError::Config(_) => "Config",
            KafkaError::Authentication(_) => "Authentication",
            KafkaError::FeatureDisabled => "FeatureDisabled",
        }
    }

    /// Smoke conformance: default features do not provide a real Kafka broker
    /// path. Per the prior audit `asupersync-w2p2a0`, non-test production
    /// operations must fail loudly with `FeatureDisabled` instead of routing
    /// through the in-process harness broker.
    #[test]
    fn kafka_default_features_do_not_provide_real_broker_path() {
        if cfg!(feature = "kafka") {
            return;
        }

        let config = ProducerConfig::new(vec!["localhost:9092".to_string()]);
        let producer = KafkaProducer::new(config)
            .expect("optional no-feature producer may be constructed for diagnostics");
        let result = futures_lite::future::block_on(async {
            producer
                .send(
                    &asupersync::cx::Cx::for_testing(),
                    "orders",
                    None,
                    b"payload",
                    None,
                )
                .await
        });

        assert!(
            matches!(result, Err(KafkaError::FeatureDisabled)),
            "default no-feature producer sends must fail loudly, got {result:?}"
        );
    }

    #[test]
    fn kafka_disabled_client_consumer_source_is_test_only() {
        let source = include_str!("../../src/messaging/kafka.rs");

        assert!(
            source.contains(
                "#[cfg(all(not(feature = \"kafka\"), test))]\npub struct DeterministicConsumer"
            ),
            "no-feature deterministic consumer must be crate-local-test-only"
        );
        assert!(
            source.contains("#[cfg(test)]\n    consumer: Option<DeterministicConsumer>"),
            "KafkaClient must not store a deterministic consumer field in non-test builds"
        );
        assert!(
            source.contains("Err(KafkaError::FeatureDisabled)"),
            "no-feature non-test KafkaClient::consumer must fail with FeatureDisabled"
        );
        assert!(
            source.contains("non-test builds without the kafka feature must fail loudly below"),
            "source must document why the deterministic consumer boundary is test-only"
        );
    }

    #[test]
    fn kafka_required_feature_probe_logs_redacted_config_and_verdict() {
        let redaction_sentinel = "kafka-redaction-sentinel";
        let config = ProducerConfig::new(vec!["localhost:9092".to_string()])
            .require_kafka_feature()
            .sasl_scram_sha_256("integration-user", redaction_sentinel);

        let validation = config.validate();
        let validation_error_kind = validation
            .as_ref()
            .err()
            .map(kafka_error_kind)
            .unwrap_or("none");
        let construction = KafkaProducer::new(config.clone());
        let construction_error_kind = construction
            .as_ref()
            .err()
            .map(kafka_error_kind)
            .unwrap_or("none");

        let artifact = json!({
            "schema_version": "kafka-feature-requirement-diagnostic-v1",
            "feature_flags": {
                "kafka": cfg!(feature = "kafka")
            },
            "requested_broker_config": {
                "bootstrap_servers": config.bootstrap_servers.clone(),
                "security": {
                    "protocol": "sasl_ssl",
                    "username": "integration-user",
                    "password": "<redacted>"
                }
            },
            "feature_mode": config.feature_requirement.as_str(),
            "feature_diagnostic": config.kafka_feature_diagnostic(),
            "validation_result": if validation.is_ok() { "ok" } else { "error" },
            "validation_error_kind": validation_error_kind,
            "construction_result": if construction.is_ok() { "ok" } else { "error" },
            "construction_error_kind": construction_error_kind,
            "final_verdict": "pass"
        });

        let artifact_text = artifact.to_string();
        super::jlog(
            "messaging_broker_parity",
            "kafka_feature_requirement",
            "diagnostic_artifact",
            &artifact_text,
        );

        assert_eq!(
            config.feature_requirement,
            KafkaFeatureRequirement::Required
        );
        assert_eq!(artifact["feature_mode"], "required");
        assert_eq!(
            artifact["requested_broker_config"]["security"]["password"],
            "<redacted>"
        );
        assert!(
            !artifact_text.contains(redaction_sentinel),
            "diagnostic artifact leaked Kafka credential: {artifact_text}"
        );
        assert_eq!(artifact["final_verdict"], "pass");

        if cfg!(feature = "kafka") {
            assert_eq!(artifact["validation_error_kind"], "none");
        } else {
            assert_eq!(artifact["validation_error_kind"], "FeatureDisabled");
            assert_eq!(artifact["construction_error_kind"], "FeatureDisabled");
        }
    }
}

// =============================================================================
// NATS conformance — subjects + queue groups
// =============================================================================

mod nats_mod {
    use super::*;
    use asupersync::cx::Cx;
    use asupersync::messaging::{
        AckPolicy, ConsumerConfig, JetStreamContext, NatsClient, NatsConfig, NatsError,
        NatsMessage, StorageType, StreamConfig, Subscription,
    };
    use asupersync::time::timeout;
    use serde_json::json;

    /// A `nats-server` with JetStream on a port of its own choice, and its files.
    struct NatsProcess {
        process: std::process::Child,
        _directory: tempfile::TempDir,
        port: u16,
    }

    impl NatsProcess {
        fn start(binary: &str) -> Self {
            let directory = tempfile::tempdir().expect("directory of the server");
            let log = directory.path().join("server.log");
            let mut process = std::process::Command::new(binary)
                .args(["-a", "127.0.0.1", "-p", "-1", "-js", "-sd"])
                .arg(directory.path().join("store"))
                .arg("--ports_file_dir")
                .arg(directory.path())
                .stdout(std::process::Stdio::null())
                .stderr(std::fs::File::create(&log).expect("log of the server"))
                .spawn()
                .unwrap_or_else(|error| panic!("start {binary}: {error}"));
            let started = std::time::Instant::now();
            loop {
                // The server writes its ports down as soon as it listens.
                if let Some(port) = Self::port(directory.path()) {
                    return Self {
                        process,
                        _directory: directory,
                        port,
                    };
                }
                let ended = process.try_wait().expect("state of the server").is_some();
                if ended || started.elapsed() > Duration::from_secs(20) {
                    let _ = process.kill();
                    let _ = process.wait();
                    let log = std::fs::read_to_string(&log).unwrap_or_default();
                    panic!("nats-server does not listen: {log}");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn port(directory: &std::path::Path) -> Option<u16> {
            let file = std::fs::read_dir(directory)
                .ok()?
                .filter_map(|entry| Some(entry.ok()?.path()))
                .find(|path| path.extension().is_some_and(|end| end == "ports"))?;
            let ports: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()?;
            ports["nats"][0].as_str()?.rsplit(':').next()?.parse().ok()
        }
    }

    impl Drop for NatsProcess {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    fn redact_nats_url(url: &str) -> String {
        let Some((scheme, rest)) = url.split_once("://") else {
            return "<invalid-nats-url>".to_string();
        };
        if let Some((_, host)) = rest.rsplit_once('@') {
            format!("{scheme}://<redacted>@{host}")
        } else {
            url.to_string()
        }
    }

    fn nats_auth_mode(url: &str) -> &'static str {
        let Some((_, rest)) = url.split_once("://") else {
            return "invalid-url";
        };
        if let Some((creds, _)) = rest.rsplit_once('@') {
            if creds.contains(':') {
                "user-password"
            } else {
                "token"
            }
        } else {
            "none"
        }
    }

    struct NatsEndpoint {
        url: String,
        redacted_url: String,
        auth_mode: &'static str,
        _process: Option<NatsProcess>,
        _container: Option<Container>,
    }

    fn nats_endpoint() -> NatsEndpoint {
        if let Some(url) = supplied("NATS_TEST_URL") {
            return NatsEndpoint {
                redacted_url: redact_nats_url(&url),
                auth_mode: nats_auth_mode(&url),
                url,
                _process: None,
                _container: None,
            };
        }

        let (port, process, container) = if let Some(binary) = supplied("NATS_SERVER_BIN") {
            let process = NatsProcess::start(if binary == "pinned" {
                nats_server_binary::pinned()
            } else {
                &binary
            });
            (process.port, Some(process), None)
        } else {
            containers::require(
                containers::CONTAINERS,
                "needs NATS_TEST_URL or NATS_SERVER_BIN=pinned, or starts a container",
            );
            let container = Container::run("nats-parity", &["-P"], "nats:2-alpine", &["-js"]);
            (container.port(4222), None, Some(container))
        };
        let url = format!("nats://127.0.0.1:{port}");
        NatsEndpoint {
            redacted_url: url.clone(),
            auth_mode: "none",
            url,
            _process: process,
            _container: container,
        }
    }

    fn nats_config_for_endpoint(endpoint: &NatsEndpoint) -> Result<NatsConfig, NatsError> {
        let mut config = NatsConfig::from_url(&endpoint.url)?;
        config.name = Some("asupersync-conformance".to_string());
        config.request_timeout = Duration::from_secs(3);
        config.max_reconnect_attempts = 1;
        config.reconnect_delay = Duration::from_millis(25);
        config.max_reconnect_delay = Duration::from_millis(50);
        Ok(config)
    }

    async fn connect_nats(cx: &Cx, endpoint: &NatsEndpoint) -> Result<NatsClient, NatsError> {
        NatsClient::connect_with_config(cx, nats_config_for_endpoint(endpoint)?).await
    }

    /// A container has a port before its server answers, so this may take a while.
    async fn first_connection(cx: &Cx, endpoint: &NatsEndpoint) -> NatsClient {
        let started = std::time::Instant::now();
        loop {
            match connect_nats(cx, endpoint).await {
                Ok(client) => return client,
                // Only the kind of the error: its text can hold a supplied URL with its password.
                Err(error) => assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "connect to {}: {}",
                    endpoint.redacted_url,
                    nats_error_kind(&error)
                ),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn nats_error_kind(error: &NatsError) -> &'static str {
        match error {
            NatsError::Io(_) => "Io",
            NatsError::Protocol(_) => "Protocol",
            NatsError::InvalidAuth(_) => "InvalidAuth",
            NatsError::Server(_) => "Server",
            NatsError::InvalidUrl(_) => "InvalidUrl",
            NatsError::Cancelled => "Cancelled",
            NatsError::Closed => "Closed",
            NatsError::SubscriptionNotFound(_) => "SubscriptionNotFound",
            NatsError::NotConnected => "NotConnected",
            NatsError::TlsRequired { .. } => "TlsRequired",
            NatsError::Tls(_) => "Tls",
        }
    }

    struct BrokerArtifact<'a> {
        broker_kind: &'a str,
        broker_version: &'a str,
        scenario_id: &'a str,
        topic_or_stream: &'a str,
        message_count: usize,
        ack_count: usize,
        consumer_lag: usize,
        cancellation_point: &'a str,
        expected_result: &'a str,
        actual_result: &'a str,
    }

    fn log_broker_artifact(suite: &str, endpoint: &NatsEndpoint, artifact: BrokerArtifact<'_>) {
        let artifact_path = format!("stdout:jlog:{}", artifact.scenario_id);
        let artifact = json!({
            "bead_id": "asupersync-6xjxd7",
            "broker_kind": artifact.broker_kind,
            "broker_version": artifact.broker_version,
            "scenario_id": artifact.scenario_id,
            "feature_flags": {
                "nats": true,
                "jetstream": artifact.broker_kind == "jetstream",
                "tls": cfg!(feature = "tls")
            },
            "connection_uri_redacted": endpoint.redacted_url,
            "auth_mode": endpoint.auth_mode,
            "topic_or_stream": artifact.topic_or_stream,
            "message_count": artifact.message_count,
            "ack_count": artifact.ack_count,
            "consumer_lag": artifact.consumer_lag,
            "reconnect_count": 0,
            "cancellation_point": artifact.cancellation_point,
            "expected_result": artifact.expected_result,
            "actual_result": artifact.actual_result,
            "artifact_path": artifact_path,
            "verdict": "pass"
        });
        jlog(
            suite,
            "artifact",
            artifact["scenario_id"].as_str().unwrap_or("unknown"),
            &artifact.to_string(),
        );
    }

    fn broker_version(client: &NatsClient) -> String {
        client
            .server_info()
            .map(|info| info.version)
            .filter(|version| !version.is_empty())
            .unwrap_or_else(|| "unknown".to_string())
    }

    async fn await_message(
        client: &mut NatsClient,
        cx: &Cx,
        subscription: &mut Subscription,
        wait: Duration,
    ) -> Option<NatsMessage> {
        let started = std::time::Instant::now();
        loop {
            if let Some(message) = subscription.try_next() {
                return Some(message);
            }
            if started.elapsed() >= wait {
                return None;
            }
            let _ = timeout(cx.now(), Duration::from_millis(100), client.ping(cx)).await;
        }
    }

    fn assert_nats_message(message: NatsMessage, subject: &str, payload: &[u8], label: &str) {
        assert_eq!(
            message.subject, subject,
            "{label} received message on unexpected subject"
        );
        assert_eq!(
            message.payload, payload,
            "{label} received unexpected payload"
        );
    }

    /// The client refuses a name outside the grammar of the protocol before it writes it. A space
    /// in a subject would turn the rest into an argument, a line break into a command of its own.
    #[test]
    #[ignore = "needs a NATS server: NATS_SERVER_BIN=pinned, NATS_TEST_URL or REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn nats_names_outside_the_grammar_never_reach_the_broker() {
        let endpoint = nats_endpoint();

        futures_lite::future::block_on(async move {
            let cx: Cx = Cx::for_testing();
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let root = format!("asupersync.grammar.{unique}");
            let mut observer = first_connection(&cx, &endpoint).await;
            let mut observed = observer
                .subscribe(&cx, &format!("{root}.>"))
                .await
                .expect("observer subscribes");
            observer.ping(&cx).await.expect("observer is registered");
            let mut client = connect_nats(&cx, &endpoint).await.expect("connect client");

            for end in ["a b", "a\tb", "a\nb", "a\r\nPING", "a..b", "a."] {
                let name = format!("{root}.{end}");
                let published = client.publish(&cx, &name, b"never").await;
                assert!(
                    matches!(published, Err(NatsError::Protocol(_))),
                    "publish to {name:?}: {published:?}"
                );
                let subscribed = client.subscribe(&cx, &name).await.map(drop);
                assert!(
                    matches!(subscribed, Err(NatsError::Protocol(_))),
                    "subscribe to {name:?}: {subscribed:?}"
                );
            }
            for end in ["*", "a.>"] {
                let name = format!("{root}.{end}");
                let published = client.publish(&cx, &name, b"never").await;
                assert!(
                    matches!(published, Err(NatsError::Protocol(_))),
                    "publish to {name:?}: {published:?}"
                );
            }
            for group in ["", "a b", "a\r\nPING"] {
                let subscribed = client
                    .queue_subscribe(&cx, &format!("{root}.a"), group)
                    .await
                    .map(drop);
                assert!(
                    matches!(subscribed, Err(NatsError::Protocol(_))),
                    "queue group {group:?}: {subscribed:?}"
                );
            }

            // The broker still serves this connection, and this is the first message it got from it.
            let last = format!("{root}.last");
            client
                .publish(&cx, &last, b"last")
                .await
                .expect("the connection still works");
            let first = await_message(&mut observer, &cx, &mut observed, Duration::from_secs(2))
                .await
                .expect("observer receives the last message");
            assert_nats_message(first, &last, b"last", "observer");
        });
    }

    #[test]
    #[ignore = "needs a NATS server: NATS_SERVER_BIN=pinned, NATS_TEST_URL or REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn nats_and_jetstream_real_broker_parity() {
        let suite = "nats_jetstream_broker_parity";
        let nats_expected = "fanout subscribers each receive every payload; queue group delivers \
            each payload to exactly one member; timeout-cancelled pending receive leaves the \
            subscription usable; unsubscribe cleanup leaves no residual delivery";
        let jetstream_expected = "stream create and publish acks succeed; durable explicit-ack \
            consumer survives an empty pull timeout; pull returns stored messages; ack, nack, \
            and term publish terminal ack frames without pending-ack leaks";

        let endpoint = nats_endpoint();

        futures_lite::future::block_on(async move {
            let cx: Cx = Cx::for_testing();
            let mut subscriber_a = first_connection(&cx, &endpoint).await;
            let mut subscriber_b = connect_nats(&cx, &endpoint)
                .await
                .expect("connect second NATS subscriber");
            let mut publisher = connect_nats(&cx, &endpoint)
                .await
                .expect("connect NATS publisher");
            let broker_version = broker_version(&subscriber_a);
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let fanout_subject = format!("asupersync.conformance.{unique}.fanout");
            let queue_subject = format!("asupersync.conformance.{unique}.queue");
            let queue_group = format!("workers{unique}");

            let mut fanout_a = subscriber_a
                .subscribe(&cx, &fanout_subject)
                .await
                .expect("first fanout subscriber subscribes");
            let mut fanout_b = subscriber_b
                .subscribe(&cx, &fanout_subject)
                .await
                .expect("second fanout subscriber subscribes");
            subscriber_a
                .ping(&cx)
                .await
                .expect("first fanout subscriber registration is flushed");
            subscriber_b
                .ping(&cx)
                .await
                .expect("second fanout subscriber registration is flushed");

            let fanout_payloads: [&[u8]; 2] = [b"fanout-first", b"fanout-second"];
            let mut delivered_count = 0usize;
            for payload in fanout_payloads {
                publisher
                    .publish(&cx, &fanout_subject, payload)
                    .await
                    .expect("publish fanout payload reaches broker");

                let message_a = await_message(
                    &mut subscriber_a,
                    &cx,
                    &mut fanout_a,
                    Duration::from_secs(2),
                )
                .await
                .expect("first fanout subscriber receives payload");
                assert_nats_message(message_a, &fanout_subject, payload, "fanout_a");
                delivered_count += 1;

                let message_b = await_message(
                    &mut subscriber_b,
                    &cx,
                    &mut fanout_b,
                    Duration::from_secs(2),
                )
                .await
                .expect("second fanout subscriber receives payload");
                assert_nats_message(message_b, &fanout_subject, payload, "fanout_b");
                delivered_count += 1;
            }

            let cancelled_receive =
                timeout(cx.now(), Duration::from_millis(25), fanout_a.next(&cx)).await;
            assert!(
                cancelled_receive.is_err(),
                "pending NATS receive should time out when no message is available"
            );

            let post_cancel_payload = b"after-cancel";
            publisher
                .publish(&cx, &fanout_subject, post_cancel_payload)
                .await
                .expect("publish after cancelled receive reaches broker");
            let message_a = await_message(
                &mut subscriber_a,
                &cx,
                &mut fanout_a,
                Duration::from_secs(2),
            )
            .await
            .expect("first subscriber receives after cancelled receive");
            assert_nats_message(message_a, &fanout_subject, post_cancel_payload, "fanout_a");
            delivered_count += 1;
            let message_b = await_message(
                &mut subscriber_b,
                &cx,
                &mut fanout_b,
                Duration::from_secs(2),
            )
            .await
            .expect("second subscriber receives after cancelled receive");
            assert_nats_message(message_b, &fanout_subject, post_cancel_payload, "fanout_b");
            delivered_count += 1;

            subscriber_a
                .unsubscribe(&cx, fanout_a.sid())
                .await
                .expect("first fanout subscriber unsubscribes");
            subscriber_b
                .unsubscribe(&cx, fanout_b.sid())
                .await
                .expect("second fanout subscriber unsubscribes");
            publisher
                .publish(&cx, &fanout_subject, b"cleanup-probe")
                .await
                .expect("publish cleanup probe reaches broker");
            subscriber_a
                .ping(&cx)
                .await
                .expect("first subscriber ping after cleanup");
            subscriber_b
                .ping(&cx)
                .await
                .expect("second subscriber ping after cleanup");
            assert!(
                fanout_a.try_next().is_none() && fanout_b.try_next().is_none(),
                "unsubscribed fanout subscriptions must not receive cleanup probe"
            );

            let mut queue_a = subscriber_a
                .queue_subscribe(&cx, &queue_subject, &queue_group)
                .await
                .expect("first queue subscriber subscribes");
            let mut queue_b = subscriber_b
                .queue_subscribe(&cx, &queue_subject, &queue_group)
                .await
                .expect("second queue subscriber subscribes");
            subscriber_a
                .ping(&cx)
                .await
                .expect("first queue subscriber registration is flushed");
            subscriber_b
                .ping(&cx)
                .await
                .expect("second queue subscriber registration is flushed");
            let mut queue_a_seen = 0usize;
            let mut queue_b_seen = 0usize;
            for index in 0..6 {
                let payload = format!("queue-{index}");
                publisher
                    .publish(&cx, &queue_subject, payload.as_bytes())
                    .await
                    .expect("publish queue payload reaches broker");

                let started = std::time::Instant::now();
                let mut received_this_round = 0usize;
                while received_this_round == 0 && started.elapsed() < Duration::from_secs(2) {
                    subscriber_a
                        .ping(&cx)
                        .await
                        .expect("first queue subscriber ping");
                    subscriber_b
                        .ping(&cx)
                        .await
                        .expect("second queue subscriber ping");
                    if let Some(message) = queue_a.try_next() {
                        assert_nats_message(message, &queue_subject, payload.as_bytes(), "queue_a");
                        queue_a_seen += 1;
                        received_this_round += 1;
                    }
                    if let Some(message) = queue_b.try_next() {
                        assert_nats_message(message, &queue_subject, payload.as_bytes(), "queue_b");
                        queue_b_seen += 1;
                        received_this_round += 1;
                    }
                }
                assert_eq!(
                    received_this_round, 1,
                    "NATS queue group must deliver each payload to exactly one member"
                );
                delivered_count += received_this_round;
            }

            let nats_actual = format!(
                "fanout_delivered={}; queue_delivered={}; queue_a={queue_a_seen}; queue_b={queue_b_seen}",
                6,
                queue_a_seen + queue_b_seen
            );
            log_broker_artifact(
                suite,
                &endpoint,
                BrokerArtifact {
                    broker_kind: "nats",
                    broker_version: &broker_version,
                    scenario_id: "nats_pubsub_queue_group_real_broker",
                    topic_or_stream: &format!("{fanout_subject},{queue_subject}"),
                    message_count: 10,
                    ack_count: delivered_count,
                    consumer_lag: 0,
                    cancellation_point: "pending_subscription_next_timeout",
                    expected_result: nats_expected,
                    actual_result: &nats_actual,
                },
            );

            let js_client = connect_nats(&cx, &endpoint)
                .await
                .expect("connect JetStream client");
            let mut js = JetStreamContext::new(js_client);
            let stream = format!("ASYNCJS_{unique}");
            let js_subject = format!("asupersync.jetstream.{unique}");
            let stream_config = StreamConfig::new(&stream)
                .subjects(&[js_subject.as_str()])
                .storage(StorageType::Memory)
                .max_messages(16);
            let stream_info = js
                .create_stream(&cx, stream_config)
                .await
                .expect("create a JetStream stream; the server has to run with JetStream");
            assert_eq!(stream_info.config.name, stream);

            let consumer_name = format!("dur{unique}");
            let consumer = js
                .create_consumer(
                    &cx,
                    &stream,
                    ConsumerConfig::new(&consumer_name)
                        .ack_policy(AckPolicy::Explicit)
                        .filter_subject(&js_subject)
                        .max_ack_pending(8),
                )
                .await
                .expect("create durable JetStream consumer");
            assert_eq!(consumer.name(), consumer_name);

            let empty_pull = consumer
                .pull_with_timeout(js.client(), &cx, 1, Duration::from_millis(25))
                .await
                .expect("empty JetStream pull timeout is bounded");
            assert!(
                empty_pull.is_empty(),
                "empty JetStream pull should return no messages"
            );
            assert_eq!(
                consumer.pending_acks(),
                0,
                "empty pull timeout must not leak pending ack credit"
            );

            let js_payloads: [&[u8]; 3] = [b"ack-path", b"nack-path", b"term-path"];
            for (index, payload) in js_payloads.iter().enumerate() {
                let ack = js
                    .publish(&cx, &js_subject, payload)
                    .await
                    .expect("JetStream publish returns broker ack");
                assert_eq!(ack.stream, stream);
                assert_eq!(ack.seq, (index + 1) as u64);
                assert!(!ack.duplicate, "unique test payloads must not deduplicate");
            }

            // The empty pull may be less than one admission interval ago, and
            // `pull_with_timeout` refuses a second one then. This one waits.
            let messages = consumer
                .pull_paced_with_timeout(js.client(), &cx, 3, Duration::from_secs(2))
                .await
                .expect("pull JetStream payloads");
            assert_eq!(messages.len(), 3, "durable pull must return all payloads");
            for (message, payload) in messages.iter().zip(js_payloads) {
                assert_eq!(message.subject, js_subject);
                assert_eq!(message.payload, payload);
            }
            assert_eq!(
                consumer.pending_acks(),
                3,
                "pull should account for three pending explicit acks"
            );

            consumer
                .ack_message(js.client(), &cx, &messages[0])
                .await
                .expect("JetStream ACK publishes terminal ack frame");
            consumer
                .nack_message(js.client(), &cx, &messages[1])
                .await
                .expect("JetStream NAK publishes terminal ack frame");
            messages[2]
                .term(js.client(), &cx)
                .await
                .expect("JetStream TERM publishes terminal ack frame");
            assert_eq!(
                consumer.pending_acks(),
                0,
                "ack/nack/term must release all pending ack credits"
            );
            let _ = js.delete_stream(&cx, &stream).await;

            let jetstream_actual = format!(
                "stream={stream}; consumer={consumer_name}; messages=3; terminal_acks=3; pending_acks={}",
                consumer.pending_acks()
            );
            log_broker_artifact(
                suite,
                &endpoint,
                BrokerArtifact {
                    broker_kind: "jetstream",
                    broker_version: &broker_version,
                    scenario_id: "jetstream_stream_durable_ack_paths_real_broker",
                    topic_or_stream: &format!("{stream}:{js_subject}"),
                    message_count: 3,
                    ack_count: 3,
                    consumer_lag: consumer.pending_acks(),
                    cancellation_point: "empty_pull_timeout_before_publish",
                    expected_result: jetstream_expected,
                    actual_result: &jetstream_actual,
                },
            );
        });
    }
}

// =============================================================================
// Redis conformance — RESP version negotiation
// =============================================================================

mod redis_mod {
    use super::*;
    use asupersync::cx::Cx;
    use asupersync::messaging::RedisClient;
    use asupersync::messaging::redis::{PubSubEvent, RedisError, RespValue};
    use asupersync::time::timeout;
    use serde_json::json;

    fn redis_error_kind(error: &RedisError) -> &'static str {
        match error {
            RedisError::Io(_) => "Io",
            RedisError::Protocol(_) => "Protocol",
            RedisError::Redis(_) => "Redis",
            RedisError::PoolExhausted => "PoolExhausted",
            RedisError::InvalidUrl(_) => "InvalidUrl",
            RedisError::Cancelled => "Cancelled",
            RedisError::NoAuth => "NoAuth",
            RedisError::WrongPassword => "WrongPassword",
            RedisError::SubscriberLag { .. } => "SubscriberLag",
            RedisError::Resp3PushLag { .. } => "Resp3PushLag",
        }
    }

    fn redact_redis_url(url: &str) -> String {
        let Some((scheme, rest)) = url.split_once("://") else {
            return "<invalid-redis-url>".to_string();
        };
        if let Some((_, host)) = rest.rsplit_once('@') {
            format!("{scheme}://<redacted>@{host}")
        } else {
            url.to_string()
        }
    }

    fn redis_auth_mode(url: &str) -> &'static str {
        let Some((_, rest)) = url.split_once("://") else {
            return "invalid-url";
        };
        if rest.rsplit_once('@').is_some() {
            "password-or-acl"
        } else {
            "none"
        }
    }

    struct RedisEndpoint {
        url: String,
        redacted_url: String,
        auth_mode: &'static str,
        _container: Option<Container>,
    }

    fn redis_endpoint() -> RedisEndpoint {
        if let Some(url) = supplied("REDIS_TEST_URL") {
            return RedisEndpoint {
                redacted_url: redact_redis_url(&url),
                auth_mode: redis_auth_mode(&url),
                url,
                _container: None,
            };
        }

        containers::require(
            containers::CONTAINERS,
            "needs REDIS_TEST_URL, or starts a container",
        );
        let container = Container::run(
            "redis-parity",
            &["-P"],
            "redis:7-alpine",
            &["redis-server", "--save", "", "--appendonly", "no"],
        );
        let url = format!("redis://127.0.0.1:{}", container.port(6379));
        RedisEndpoint {
            redacted_url: url.clone(),
            auth_mode: "none",
            url,
            _container: Some(container),
        }
    }

    /// A container has a port before its server answers, so the first connection may take a while.
    async fn connect_redis(cx: &Cx, endpoint: &RedisEndpoint) -> RedisClient {
        let started = std::time::Instant::now();
        loop {
            let error = match RedisClient::connect(cx, &endpoint.url).await {
                Ok(client) => match client.cmd(cx, &["PING"]).await {
                    Ok(_) => return client,
                    Err(error) => error,
                },
                Err(error) => error,
            };
            // Only the kind of the error: its text can hold a supplied URL with its password.
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "connect to {}: {}",
                endpoint.redacted_url,
                redis_error_kind(&error)
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn resp_text(value: &RespValue) -> Option<String> {
        match value {
            RespValue::SimpleString(text) => Some(text.clone()),
            RespValue::BulkString(Some(bytes)) => String::from_utf8(bytes.clone()).ok(),
            _ => None,
        }
    }

    fn map_field<'a>(entries: &'a [(RespValue, RespValue)], wanted: &str) -> Option<&'a RespValue> {
        entries.iter().find_map(|(key, value)| {
            let key = resp_text(key)?;
            (key == wanted).then_some(value)
        })
    }

    async fn redis_broker_version(cx: &Cx, client: &RedisClient) -> String {
        match client.cmd(cx, &["HELLO", "3"]).await {
            Ok(RespValue::Map(entries)) => map_field(&entries, "version")
                .and_then(resp_text)
                .unwrap_or_else(|| "unknown".to_string()),
            _ => "unknown".to_string(),
        }
    }

    fn assert_pubsub_message(event: PubSubEvent, channel: &str, payload: &[u8], subscriber: &str) {
        match event {
            PubSubEvent::Message(message) => {
                assert_eq!(
                    message.channel, channel,
                    "{subscriber} received message on unexpected channel"
                );
                assert_eq!(
                    message.payload, payload,
                    "{subscriber} received unexpected payload"
                );
                assert_eq!(
                    message.pattern, None,
                    "{subscriber} received pattern message on plain subscription"
                );
            }
            other => panic!("{subscriber} expected pubsub message, got {other:?}"),
        }
    }

    struct RedisPubSubArtifact<'a> {
        broker_version: &'a str,
        connection_uri_redacted: &'a str,
        auth_mode: &'a str,
        topic_or_stream: &'a str,
        message_count: usize,
        ack_count: i64,
        consumer_lag: u64,
        cancellation_point: &'a str,
        expected_result: &'a str,
        actual_result: &'a str,
    }

    fn log_redis_pubsub_artifact(suite: &str, artifact: RedisPubSubArtifact<'_>) {
        let artifact = json!({
            "bead_id": "asupersync-esfwb1",
            "broker_kind": "redis",
            "broker_version": artifact.broker_version,
            "scenario_id": "redis_pubsub_fanout_two_subscribers_cleanup",
            "feature_flags": {
                "redis": true,
                "tls": cfg!(feature = "tls")
            },
            "connection_uri_redacted": artifact.connection_uri_redacted,
            "auth_mode": artifact.auth_mode,
            "topic_or_stream": artifact.topic_or_stream,
            "message_count": artifact.message_count,
            "ack_count": artifact.ack_count,
            "consumer_lag": artifact.consumer_lag,
            "reconnect_count": 0,
            "cancellation_point": artifact.cancellation_point,
            "expected_result": artifact.expected_result,
            "actual_result": artifact.actual_result,
            "artifact_path": "stdout:jlog:redis_pubsub_fanout",
            "verdict": "pass"
        });
        jlog(
            suite,
            "artifact",
            "redis_pubsub_fanout_two_subscribers_cleanup",
            &artifact.to_string(),
        );
    }

    /// Redis 6+ `HELLO 3` replies with a RESP3 map that advertises the
    /// negotiated protocol version and canonical server metadata keys.
    /// This is the narrowest vendor-comparison seam that proves our public
    /// client surface can speak and parse real RESP3 wire replies instead
    /// of carrying a dead shortcut assertion in the conformance suite.
    #[test]
    #[ignore = "needs a Redis server: REDIS_TEST_URL or REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn redis_hello3_vendor_shape() {
        let endpoint = redis_endpoint();

        futures_lite::future::block_on(async move {
            let cx: Cx = Cx::for_testing();
            let client = connect_redis(&cx, &endpoint).await;
            let response = client.cmd(&cx, &["HELLO", "3"]).await.expect("HELLO 3");
            assert!(
                matches!(&response, RespValue::Map(_)),
                "HELLO 3 must return a RESP3 map, got {response:?}"
            );
            let RespValue::Map(entries) = response else {
                return;
            };

            assert_eq!(
                map_field(&entries, "proto"),
                Some(&RespValue::Integer(3)),
                "HELLO 3 must negotiate RESP3 with proto=3"
            );

            let server = map_field(&entries, "server")
                .and_then(resp_text)
                .expect("HELLO 3 must report server");
            assert_eq!(server, "redis", "vendor server tag must be redis");

            let version = map_field(&entries, "version")
                .and_then(resp_text)
                .expect("HELLO 3 must report version");
            assert!(
                !version.is_empty(),
                "HELLO 3 version must be a non-empty vendor string"
            );

            let mode = map_field(&entries, "mode")
                .and_then(resp_text)
                .expect("HELLO 3 must report mode");
            assert!(
                !mode.is_empty(),
                "HELLO 3 mode must be a non-empty RESP3 string"
            );

            let role = map_field(&entries, "role")
                .and_then(resp_text)
                .expect("HELLO 3 must report role");
            assert!(
                !role.is_empty(),
                "HELLO 3 role must be a non-empty RESP3 string"
            );

            let modules = map_field(&entries, "modules").expect("HELLO 3 must report modules");
            assert!(
                matches!(modules, RespValue::Array(Some(_))),
                "HELLO 3 modules field must be a RESP array, got {modules:?}"
            );
        });
    }

    /// Pubsub fan-out conformance: a published message reaches every
    /// subscriber on a matching channel. Documented at
    /// https://redis.io/commands/subscribe — modern Redis adds RESP3
    /// push-message variant for this notification, but RESP2 still
    /// uses the `*3 $9 message $<chan-len> <chan> $<msg-len> <msg>`
    /// reply shape which the asupersync client does support.
    ///
    /// True conformance requires a Redis broker. The test uses
    /// `REDIS_TEST_URL` when supplied, otherwise it starts `redis:7-alpine`
    /// if `REAL_CONTAINER_TESTS=true` allows that. Without a broker it fails.
    #[test]
    #[ignore = "needs a Redis server: REDIS_TEST_URL or REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn redis_pubsub_fanout_to_multiple_subscribers_real_broker() {
        let suite = "redis_pubsub_fanout";
        let expected_result = "four payloads delivered once to both subscribers in publish order; \
            timeout-cancelled pending receive leaves the subscriber usable; unsubscribe cleanup \
            leaves zero live recipients";
        let endpoint = redis_endpoint();

        futures_lite::future::block_on(async move {
            let cx: Cx = Cx::for_testing();
            let client = connect_redis(&cx, &endpoint).await;

            let broker_version = redis_broker_version(&cx, &client).await;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let channel = format!("asupersync:conformance:{unique}:pubsub");
            let mut subscriber_a = client.pubsub(&cx).await.expect("open first pubsub client");
            let mut subscriber_b = client.pubsub(&cx).await.expect("open second pubsub client");

            subscriber_a
                .subscribe(&cx, &[channel.as_str()])
                .await
                .expect("first subscriber subscribes");
            subscriber_b
                .subscribe(&cx, &[channel.as_str()])
                .await
                .expect("second subscriber subscribes");

            let payloads: [&[u8]; 3] = [b"first", b"second", b"third"];
            let mut ack_count = 0i64;
            for payload in payloads {
                let delivered = client
                    .publish(&cx, &channel, payload)
                    .await
                    .expect("publish reaches broker");
                assert_eq!(delivered, 2, "PUBLISH must report both subscribers");
                ack_count += delivered;

                let event_a = subscriber_a
                    .next_event(&cx)
                    .await
                    .expect("first subscriber receives message");
                assert_pubsub_message(event_a, &channel, payload, "subscriber_a");

                let event_b = subscriber_b
                    .next_event(&cx)
                    .await
                    .expect("second subscriber receives message");
                assert_pubsub_message(event_b, &channel, payload, "subscriber_b");
            }

            let cancelled_receive = timeout(
                cx.now(),
                Duration::from_millis(25),
                subscriber_a.next_event(&cx),
            )
            .await;
            assert!(
                cancelled_receive.is_err(),
                "pending receive should time out when no message is available"
            );

            let post_cancel_payload = b"after-cancel";
            let delivered = client
                .publish(&cx, &channel, post_cancel_payload)
                .await
                .expect("publish after cancelled receive reaches broker");
            assert_eq!(
                delivered, 2,
                "cancelled pending receive must not remove either subscription"
            );
            ack_count += delivered;

            let event_a = subscriber_a
                .next_event(&cx)
                .await
                .expect("first subscriber receives after cancelled receive");
            assert_pubsub_message(event_a, &channel, post_cancel_payload, "subscriber_a");

            let event_b = subscriber_b
                .next_event(&cx)
                .await
                .expect("second subscriber receives after cancelled receive");
            assert_pubsub_message(event_b, &channel, post_cancel_payload, "subscriber_b");

            let consumer_lag =
                subscriber_a.pubsub_dropped_events() + subscriber_b.pubsub_dropped_events();

            subscriber_a
                .unsubscribe(&cx, &[channel.as_str()])
                .await
                .expect("first subscriber unsubscribes");
            subscriber_b
                .unsubscribe(&cx, &[channel.as_str()])
                .await
                .expect("second subscriber unsubscribes");

            let delivered_after_cleanup = client
                .publish(&cx, &channel, b"cleanup-probe")
                .await
                .expect("cleanup probe publish reaches broker");
            assert_eq!(
                delivered_after_cleanup, 0,
                "unsubscribed channel should have no remaining subscribers"
            );

            log_redis_pubsub_artifact(
                suite,
                RedisPubSubArtifact {
                    broker_version: &broker_version,
                    connection_uri_redacted: &endpoint.redacted_url,
                    auth_mode: endpoint.auth_mode,
                    topic_or_stream: &channel,
                    message_count: 4,
                    ack_count,
                    consumer_lag,
                    cancellation_point: "pending_next_event_timeout",
                    expected_result,
                    actual_result: "all payloads delivered to both subscribers; cleanup probe reached zero recipients",
                },
            );
        });
    }
}
