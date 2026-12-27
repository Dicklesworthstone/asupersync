//! Regression & security proof suite for asupersync-bi2462.211:
//! raw librdkafka property aliases (`metadata.broker.list`, `sasl.mechanism`),
//! comma-separated / scheme-prefixed bootstrap lists, and TLS-weakening raw
//! properties (`enable.ssl.certificate.verification`,
//! `ssl.endpoint.identification.algorithm`, weakening `security.protocol` /
//! `sasl.*`) must never bypass Kafka remote-plaintext and TLS enforcement across
//! `ProducerConfig`, `ConsumerConfig`, `TransactionalProducer`, `KafkaAdmin`,
//! and `KafkaClient`.

use asupersync::messaging::kafka::{
    KafkaAdmin, KafkaError, KafkaProducer, KafkaSaslConfig, KafkaSecurityConfig, KafkaTlsConfig,
    ProducerConfig, TransactionalConfig, TransactionalProducer,
};
use asupersync::messaging::kafka_consumer::{ConsumerConfig, KafkaConsumer};

fn assert_config_err_mentions(
    result: Result<(), KafkaError>,
    expected_substring: &str,
    case: &str,
) {
    match result {
        Err(KafkaError::Config(msg)) => {
            assert!(
                msg.contains(expected_substring),
                "case `{case}`: expected Config error containing `{expected_substring}`, got: {msg}"
            );
        }
        other => panic!(
            "case `{case}`: expected Err(KafkaError::Config(_)) mentioning `{expected_substring}`, got: {other:?}"
        ),
    }
}

fn assert_all_four_clients_reject_producer_cfg(
    config: ProducerConfig,
    expected_substring: &str,
    case: &str,
) {
    assert_config_err_mentions(
        config.validate(),
        expected_substring,
        &format!("{case}/validate"),
    );
    assert_config_err_mentions(
        KafkaProducer::new(config.clone()).map(|_| ()),
        expected_substring,
        &format!("{case}/producer"),
    );
    assert_config_err_mentions(
        TransactionalProducer::new(TransactionalConfig::new(
            config.clone(),
            "tx-bi2462-211".to_owned(),
        ))
        .map(|_| ()),
        expected_substring,
        &format!("{case}/transactional"),
    );
    match KafkaAdmin::new(config) {
        Err(asupersync::messaging::kafka::KafkaAdminError::Client(err)) => {
            assert_config_err_mentions(Err(err), expected_substring, &format!("{case}/admin"));
        }
        other => {
            panic!("case `{case}/admin`: expected KafkaAdminError::Client(Config), got: {other:?}")
        }
    }
}

fn assert_consumer_rejects(config: ConsumerConfig, expected_substring: &str, case: &str) {
    assert_config_err_mentions(
        config.validate(),
        expected_substring,
        &format!("{case}/consumer-validate"),
    );
    assert_config_err_mentions(
        KafkaConsumer::new(config).map(|_| ()),
        expected_substring,
        &format!("{case}/consumer-new"),
    );
}

#[test]
fn bi2462_211_comma_separated_and_scheme_bootstrap_bypasses_are_rejected() {
    let cases = [
        (
            "ipv4_loopback_then_remote_no_port",
            "127.0.0.1:9092,broker.example",
        ),
        (
            "ipv6_loopback_then_remote",
            "[::1]:9092,broker.example:9092",
        ),
        ("localhost_then_remote", "localhost:9092, 10.20.30.40:9092"),
        ("trailing_comma_empty_segment", "127.0.0.1:9092,"),
        ("leading_comma_remote", ",broker.example:9092"),
        ("plaintext_scheme_remote", "PLAINTEXT://broker.example:9092"),
        (
            "sasl_plaintext_scheme_remote",
            "SASL_PLAINTEXT://broker.example:9092",
        ),
    ];

    for (name, endpoint) in cases {
        let p_cfg = ProducerConfig::new(vec![endpoint.to_owned()]);
        assert_all_four_clients_reject_producer_cfg(p_cfg, "bootstrap", name);

        let c_cfg = ConsumerConfig::new(vec![endpoint.to_owned()], "grp-bi2462-211");
        assert_consumer_rejects(c_cfg, "bootstrap", name);
    }

    // Even when typed security is TLS, an explicit per-broker PLAINTEXT:// or
    // SASL_PLAINTEXT:// scheme to a remote broker overrides security.protocol
    // in librdkafka and must be rejected.
    for scheme in [
        "PLAINTEXT://broker.example:9092",
        "SASL_PLAINTEXT://broker.example:9092",
    ] {
        let tls_p = ProducerConfig::new(vec![scheme.to_owned()]).tls(KafkaTlsConfig::new());
        assert_all_four_clients_reject_producer_cfg(tls_p, "plaintext", scheme);

        let tls_c = ConsumerConfig::new(vec![scheme.to_owned()], "grp-bi2462-211")
            .tls(KafkaTlsConfig::new());
        assert_consumer_rejects(tls_c, "plaintext", scheme);
    }

    // Valid multi-endpoint loopback comma list stays accepted.
    assert!(
        ProducerConfig::new(vec!["127.0.0.1:9092,localhost:9093,[::1]:9094".to_owned()])
            .validate()
            .is_ok()
    );
    assert!(
        ConsumerConfig::new(
            vec!["127.0.0.1:9092,localhost:9093,[::1]:9094".to_owned()],
            "grp-bi2462-211"
        )
        .validate()
        .is_ok()
    );
}

#[test]
fn bi2462_211_raw_metadata_broker_list_alias_is_rejected_for_all_clients() {
    for (key, value) in [
        ("metadata.broker.list", "broker.example:9092"),
        ("metadata.broker.list", "127.0.0.1:9092"),
        ("Metadata.Broker.List", "broker.example:9092"),
        ("  metadata.broker.list ", "broker.example:9092"),
    ] {
        let p_cfg =
            ProducerConfig::new(vec!["127.0.0.1:9092".to_owned()]).with_property(key, value);
        assert_all_four_clients_reject_producer_cfg(p_cfg, "metadata.broker.list", key);

        let p_tls = ProducerConfig::new(vec!["broker.example:9093".to_owned()])
            .tls(KafkaTlsConfig::new())
            .with_property(key, value);
        assert_all_four_clients_reject_producer_cfg(p_tls, "metadata.broker.list", key);

        let c_cfg = ConsumerConfig::new(vec!["127.0.0.1:9092".to_owned()], "grp-bi2462-211")
            .with_property(key, value);
        assert_consumer_rejects(c_cfg, "metadata.broker.list", key);
    }

    // Raw `bootstrap.servers` remains accepted and overwritten by typed
    // `bootstrap_servers` (pinned by `typed_fields_win_over_raw_properties_in_the_client_config`).
    assert!(
        ProducerConfig::new(vec!["127.0.0.1:9092".to_owned()])
            .with_property("bootstrap.servers", "raw-host:9092")
            .validate()
            .is_ok()
    );
    assert!(
        ConsumerConfig::new(vec!["127.0.0.1:9092".to_owned()], "grp-bi2462-211")
            .with_property("bootstrap.servers", "raw-host:9092")
            .validate()
            .is_ok()
    );
}

#[test]
fn bi2462_211_tls_verification_and_security_weakening_raw_properties_are_rejected() {
    let weakening_cases = [
        (
            "enable.ssl.certificate.verification",
            "false",
            "enable.ssl.certificate.verification",
        ),
        (
            "enable.ssl.certificate.verification",
            "0",
            "enable.ssl.certificate.verification",
        ),
        (
            "enable.ssl.certificate.verification",
            "off",
            "enable.ssl.certificate.verification",
        ),
        (
            "Enable.SSL.Certificate.Verification",
            "FALSE",
            "enable.ssl.certificate.verification",
        ),
        (
            "ssl.endpoint.identification.algorithm",
            "none",
            "ssl.endpoint.identification.algorithm",
        ),
        (
            "ssl.endpoint.identification.algorithm",
            "",
            "ssl.endpoint.identification.algorithm",
        ),
        (
            "SSL.Endpoint.Identification.Algorithm",
            "NONE",
            "ssl.endpoint.identification.algorithm",
        ),
        ("security.protocol", "plaintext", "security.protocol"),
        ("security.protocol", "sasl_plaintext", "security.protocol"),
        ("security.protocol", "ssl", "security.protocol"),
        ("sasl.mechanism", "PLAIN", "sasl.mechanism"),
        ("sasl.mechanisms", "PLAIN", "sasl.mechanisms"),
        ("sasl.mechanisms", "SCRAM-SHA-256", "sasl.mechanisms"),
    ];

    let sasl = KafkaSaslConfig::scram_sha_512("user", "secret");
    for (key, value, expected_key) in weakening_cases {
        let p_cfg = ProducerConfig::new(vec!["broker.example:9093".to_owned()])
            .security(KafkaSecurityConfig::SaslSsl(sasl.clone()))
            .with_property(key, value);
        assert_all_four_clients_reject_producer_cfg(p_cfg, expected_key, &format!("{key}={value}"));

        let c_cfg = ConsumerConfig::new(vec!["broker.example:9093".to_owned()], "grp-bi2462-211")
            .security(KafkaSecurityConfig::SaslSsl(sasl.clone()))
            .with_property(key, value);
        assert_consumer_rejects(c_cfg, expected_key, &format!("{key}={value}"));
    }

    // Also reject cert/hostname verification disabling on TLS (without SASL) and loopback.
    for (key, value) in [
        ("enable.ssl.certificate.verification", "false"),
        ("ssl.endpoint.identification.algorithm", "none"),
    ] {
        let p_tls = ProducerConfig::new(vec!["broker.example:9093".to_owned()])
            .tls(KafkaTlsConfig::new())
            .with_property(key, value);
        assert_all_four_clients_reject_producer_cfg(p_tls, key, &format!("tls/{key}={value}"));

        let p_loop =
            ProducerConfig::new(vec!["127.0.0.1:9092".to_owned()]).with_property(key, value);
        assert_all_four_clients_reject_producer_cfg(p_loop, key, &format!("loop/{key}={value}"));
    }

    // Non-weakening values and pass-through `ssl.*` keys stay accepted.
    let safe_p = ProducerConfig::new(vec!["broker.example:9093".to_owned()])
        .security(KafkaSecurityConfig::SaslSsl(sasl.clone()))
        .with_property("enable.ssl.certificate.verification", "true")
        .with_property("ssl.endpoint.identification.algorithm", "https")
        .with_property("security.protocol", "sasl_ssl")
        .with_property("sasl.mechanisms", "SCRAM-SHA-512")
        .with_property("ssl.ca.pem", "-----BEGIN CERTIFICATE-----\n...")
        .with_property("ssl.crl.location", "/etc/kafka/crl.pem");
    assert!(
        safe_p.validate().is_ok(),
        "safe TLS/SASL properties must remain accepted"
    );

    let safe_c = ConsumerConfig::new(vec!["broker.example:9093".to_owned()], "grp-bi2462-211")
        .security(KafkaSecurityConfig::SaslSsl(sasl))
        .with_property("enable.ssl.certificate.verification", "true")
        .with_property("ssl.endpoint.identification.algorithm", "https")
        .with_property("ssl.ca.pem", "-----BEGIN CERTIFICATE-----\n...")
        .with_property("ssl.crl.location", "/etc/kafka/crl.pem");
    assert!(
        safe_c.validate().is_ok(),
        "safe consumer TLS/SASL properties must remain accepted"
    );
}

#[cfg(feature = "kafka")]
#[test]
fn bi2462_211_native_kafka_client_rejects_alias_and_applies_raw_properties_to_consumer() {
    use asupersync::messaging::kafka::KafkaClient;
    use asupersync::runtime::RuntimeBuilder;

    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("build current-thread runtime");

    rt.block_on(async {
        let bad_alias = ProducerConfig::new(vec!["127.0.0.1:9092".to_owned()])
            .with_property("metadata.broker.list", "broker.example:9092");
        assert_config_err_mentions(
            KafkaClient::new(bad_alias).await.map(|_| ()),
            "metadata.broker.list",
            "kafka-client/metadata.broker.list",
        );

        let bad_comma = ProducerConfig::new(vec!["127.0.0.1:9092,broker.example:9092".to_owned()]);
        assert_config_err_mentions(
            KafkaClient::new(bad_comma).await.map(|_| ()),
            "bootstrap",
            "kafka-client/comma-remote",
        );

        // Prove `KafkaClient::consumer` no longer silently drops `extra_properties`
        // (and forwards safe raw properties to librdkafka, which accepts valid keys
        // such as `socket.timeout.ms` and rejects unknown keys).
        let with_safe_prop = ProducerConfig::new(vec!["127.0.0.1:1".to_owned()])
            .client_id("bi2462-211-client")
            .with_property("bootstrap.servers", "ignored-raw:9999")
            .with_property("socket.timeout.ms", "1500");
        let mut client = KafkaClient::new(with_safe_prop)
            .await
            .expect("loopback KafkaClient with valid raw properties must construct");
        let consumer = client
            .consumer("bi2462-211-topic")
            .await
            .expect("KafkaClient::consumer must construct with valid raw properties");
        assert_eq!(consumer.topic(), "bi2462-211-topic");
    });
}

/// E2E-SVC-08 of the service suite (asupersync-bi2462.294.6): a refused configuration reaches no
/// broker. A listener on this machine's own address outside loopback counts the connections of every
/// client type. The control gives the same clients an address that they accept, and there the
/// listener sees each of them, so zero connections is not what an idle client looks like.
#[cfg(feature = "kafka")]
mod a_refused_broker_is_never_contacted {
    use super::*;
    use asupersync::Cx;
    use asupersync::messaging::kafka::{KafkaClient, KafkaNewTopic};
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::time::{sleep, timeout, wall_now};
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const CLIENTS: [&str; 5] = [
        "producer",
        "transactional producer",
        "admin client",
        "consumer",
        "KafkaClient",
    ];
    const TOPIC: &str = "bi2462-211";
    /// How long an accepted client may take for its first connection.
    const CONTACT_LIMIT: Duration = Duration::from_secs(20);

    /// Counts the connections that arrive at one address and closes each of them.
    struct Door {
        address: SocketAddr,
        opened: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Door {
        fn open(ip: IpAddr) -> Self {
            let listener = TcpListener::bind((ip, 0)).expect("bind the counting listener");
            listener.set_nonblocking(true).expect("nonblocking");
            let address = listener.local_addr().expect("listener address");
            let opened = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (count, ended) = (Arc::clone(&opened), Arc::clone(&stop));
            let thread = std::thread::spawn(move || {
                while !ended.load(Ordering::Acquire) {
                    if listener.accept().is_ok() {
                        count.fetch_add(1, Ordering::AcqRel);
                    } else {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            });
            Self {
                address,
                opened,
                stop,
                thread: Some(thread),
            }
        }

        fn connections(&self) -> usize {
            self.opened.load(Ordering::Acquire)
        }

        /// Drives `work` until somebody has connected. Its own result says nothing here: without a
        /// broker behind the listener it can only be an error.
        async fn until_a_visit(&self, work: impl Future) {
            let mut work = std::pin::pin!(work);
            let mut ended = false;
            let started = Instant::now();
            while self.connections() == 0 && started.elapsed() < CONTACT_LIMIT {
                let pause = Duration::from_millis(20);
                if ended {
                    sleep(wall_now(), pause).await;
                } else {
                    ended = timeout(wall_now(), pause, work.as_mut()).await.is_ok();
                }
            }
        }
    }

    impl Drop for Door {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// One way to name a broker: what the caller types, and a raw property beside it.
    struct Naming {
        way: &'static str,
        typed: String,
        raw: Option<(&'static str, String)>,
    }

    impl Naming {
        /// Everything that librdkafka understands as "connect to `broker` without TLS".
        fn all_of(broker: SocketAddr) -> [Self; 4] {
            let typed = |way, typed| Self {
                way,
                typed,
                raw: None,
            };
            [
                typed("bootstrap address", broker.to_string()),
                typed("plaintext scheme", format!("PLAINTEXT://{broker}")),
                typed("comma list after loopback", format!("[::1]:1,{broker}")),
                Self {
                    way: "metadata.broker.list",
                    typed: "127.0.0.1:1".to_owned(),
                    raw: Some(("metadata.broker.list", broker.to_string())),
                },
            ]
        }

        /// What the refusal has to name, so that the caller finds the line to change.
        fn named_in_the_error(&self) -> &'static str {
            self.raw.as_ref().map_or("bootstrap", |(key, _)| key)
        }

        fn producer(&self) -> ProducerConfig {
            let mut config = ProducerConfig::new(vec![self.typed.clone()]);
            config.request_timeout = Duration::from_secs(1);
            match &self.raw {
                Some((key, value)) => config.with_property(*key, value),
                None => config,
            }
        }

        fn consumer(&self) -> ConsumerConfig {
            let config = ConsumerConfig::new(vec![self.typed.clone()], TOPIC);
            match &self.raw {
                Some((key, value)) => config.with_property(*key, value),
                None => config,
            }
        }
    }

    /// Creates one client. If the configuration is accepted, uses it until the door has seen it.
    async fn create_and_use(client: &str, naming: &Naming, door: &Door) -> Result<(), String> {
        let cx = Cx::current().expect("block_on installs a context");
        let text = |error: KafkaError| error.to_string();
        match client {
            "producer" => {
                let producer = KafkaProducer::new(naming.producer()).map_err(text)?;
                door.until_a_visit(producer.send(&cx, TOPIC, None, b"record", None))
                    .await;
            }
            "transactional producer" => {
                let config = TransactionalConfig::new(naming.producer(), TOPIC.to_owned())
                    .transaction_timeout(Duration::from_secs(1));
                let producer = TransactionalProducer::new(config).map_err(text)?;
                door.until_a_visit(producer.begin_transaction(&cx)).await;
            }
            "admin client" => {
                let topic = KafkaNewTopic::new(TOPIC, 1, 1).expect("a valid topic");
                let admin = KafkaAdmin::new(naming.producer()).map_err(|e| e.to_string())?;
                let mut creation = admin
                    .create_topics(&cx, &[topic])
                    .map_err(|e| e.to_string())?;
                door.until_a_visit(creation.join()).await;
            }
            "consumer" => {
                let consumer = KafkaConsumer::new(naming.consumer()).map_err(text)?;
                consumer.subscribe(&cx, &[TOPIC]).await.map_err(text)?;
                door.until_a_visit(consumer.poll(&cx, Duration::from_secs(1)))
                    .await;
            }
            "KafkaClient" => {
                // Without a client id it creates no consumer.
                let config = naming.producer().client_id("e2e-svc-08");
                let mut client = KafkaClient::new(config).await.map_err(text)?;
                client.consumer(TOPIC).await.map_err(text)?;
                door.until_a_visit(std::future::pending::<()>()).await;
            }
            other => panic!("no client type is called {other}"),
        }
        Ok(())
    }

    fn runtime() -> Runtime {
        RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .blocking_threads(1, 4)
            .build()
            .expect("build the runtime")
    }

    /// The address with which this machine would speak to another network. Connecting a UDP socket
    /// sends nothing.
    fn own_address() -> Option<IpAddr> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
    }

    /// Never prints a configuration value: a raw property may hold a secret.
    fn row(step: &str, expected: &str, observed: &str, started: Instant) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.211\",\
             \"scenario_id\":\"E2E-SVC-08\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
             \"duration_ms\":{}}}",
            started.elapsed().as_millis()
        );
    }

    #[test]
    fn e2e_svc08_a_refused_broker_address_sees_no_connection() {
        let started = Instant::now();
        let Some(own) = own_address() else {
            row("own address", "not loopback", "not_run", started);
            panic!("not run: this machine has no address outside loopback");
        };
        let door = Door::open(own);
        drop(TcpStream::connect(door.address).expect("reach the own address"));
        while door.connections() == 0 && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let counted = format!("{} connections", door.connections());
        row("a plain TCP peer", "1 connections", &counted, started);
        assert_eq!(counted, "1 connections", "the door counts");

        let runtime = runtime();
        let mut wrong = Vec::new();
        for client in CLIENTS {
            let ways = Naming::all_of(SocketAddr::new(own, 0)).map(|naming| naming.way);
            for (index, way) in ways.into_iter().enumerate() {
                let started = Instant::now();
                let door = Door::open(own);
                let naming = &Naming::all_of(door.address)[index];
                let created = runtime.block_on(create_and_use(client, naming, &door));
                // A connection that is under way arrives within this time.
                std::thread::sleep(Duration::from_millis(100));
                let rule = naming.named_in_the_error();
                let refusal = match &created {
                    Ok(()) => "accepted".to_owned(),
                    Err(error) if error.contains(rule) => format!("refused, names {rule}"),
                    Err(_) => format!("refused, does not name {rule}"),
                };
                let expected = format!("refused, names {rule}, 0 connections");
                let observed = format!("{refusal}, {} connections", door.connections());
                let step = format!("{client}, {way}");
                row(&step, &expected, &observed, started);
                if observed != expected {
                    wrong.push(format!("{step}: {observed}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn e2e_svc08_an_accepted_broker_address_sees_every_client() {
        let runtime = runtime();
        let mut unseen = Vec::new();
        for client in CLIENTS {
            let started = Instant::now();
            let door = Door::open(Ipv4Addr::LOCALHOST.into());
            let naming = Naming {
                way: "bootstrap address",
                typed: door.address.to_string(),
                raw: None,
            };
            let created = runtime.block_on(create_and_use(client, &naming, &door));
            let seen = door.connections() > 0;
            let observed = match (&created, seen) {
                (Ok(()), true) => "accepted, connected",
                (Ok(()), false) => "accepted, never connected",
                (Err(_), _) => "refused",
            };
            let step = format!("control: {client}, loopback address");
            row(&step, "accepted, connected", observed, started);
            if observed != "accepted, connected" {
                unseen.push(format!("{step}: {observed} {created:?}"));
            }
        }
        assert!(unseen.is_empty(), "{unseen:#?}");
    }
}
