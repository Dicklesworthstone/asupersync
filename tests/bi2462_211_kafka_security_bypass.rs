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
