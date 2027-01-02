//! Kafka codecs and security modes against the librdkafka that is really linked
//! (br-asupersync-huvyi0, asupersync-bi2462.278).
//!
//! librdkafka may be built without TLS, gzip and zstd; the `kafka` feature alone
//! builds it that way. Each client of this crate must then work, or be refused
//! with an error that names the missing library and the manifest line that adds
//! it. The expected result comes from librdkafka's own list, so the same tests
//! run in both builds: here, and in `tests/fixtures/kafka-tls-codec-consumer`,
//! whose manifest has the documented line.
//!
//! The broker is librdkafka's mock cluster on loopback. It stores record batches
//! without looking into them. Some tests therefore speak to it over a plain
//! socket, as a foreign client would. No TLS handshake happens here.

#[cfg(feature = "kafka")]
mod compression_roundtrip {
    use asupersync::messaging::{Compression, ProducerConfig};

    /// huvyi0: the builder keeps every Compression variant. No client is made
    /// here; `linked_librdkafka` below does that.
    #[test]
    fn huvyi0_every_compression_variant_round_trips_through_config() {
        for compression in [
            Compression::None,
            Compression::Gzip,
            Compression::Snappy,
            Compression::Lz4,
            Compression::Zstd,
        ] {
            let config =
                ProducerConfig::new(vec!["localhost:9092".to_string()]).compression(compression);
            assert_eq!(
                config.compression, compression,
                "ProducerConfig::compression must be the variant we set"
            );
        }
    }

    /// huvyi0: Default is None — operators that don't opt into a codec
    /// don't pay the encode/decode cost.
    #[test]
    fn huvyi0_default_compression_is_none() {
        let config = ProducerConfig::default();
        assert_eq!(config.compression, Compression::None);
    }

    /// huvyi0: Compression is Copy so it can be threaded across builder
    /// chains without clone() overhead — important for the
    /// hot-path-config invariant.
    #[test]
    fn huvyi0_compression_is_copy() {
        let c = Compression::Gzip;
        let c2 = c;
        assert_eq!(c, c2);
    }

    /// huvyi0: the variants differ from each other. That each one becomes its
    /// own codec on the wire is checked in `linked_librdkafka`.
    #[test]
    fn huvyi0_compression_codec_strings_distinct() {
        let codecs = [
            Compression::None,
            Compression::Gzip,
            Compression::Snappy,
            Compression::Lz4,
            Compression::Zstd,
        ];
        for (i, a) in codecs.iter().enumerate() {
            for (j, b) in codecs.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b, "{a:?} and {b:?} must be distinct variants");
                }
            }
        }
    }
}

#[cfg(not(feature = "kafka"))]
mod compression_roundtrip_disabled {
    #[test]
    fn huvyi0_compression_tests_require_kafka_feature() {}
}

#[cfg(feature = "kafka")]
mod linked_librdkafka {
    use asupersync::Cx;
    use asupersync::messaging::kafka::{
        KafkaAdmin, KafkaAdminError, KafkaClient, KafkaError, KafkaNewTopic, KafkaSaslConfig,
        KafkaSecurityConfig, KafkaTlsConfig, TransactionalConfig, TransactionalProducer,
    };
    use asupersync::messaging::{
        AutoOffsetReset, Compression, KafkaConsumer, KafkaConsumerConfig, KafkaProducer,
        ProducerConfig,
    };
    use asupersync::runtime::RuntimeBuilder;
    use rdkafka::mocking::MockCluster;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_secs(20);
    /// A port on loopback at which nobody listens. No test waits for it.
    const NOBODY: &str = "127.0.0.1:1";
    /// Stands for a password: no error may show it.
    const MARKER: &str = "synthetic-sasl-marker";
    /// A library that librdkafka may lack: its name for it, and the feature of
    /// the `rdkafka` crate that adds it.
    type Library = Option<(&'static str, &'static str)>;
    const TLS: Library = Some(("ssl", "ssl"));
    /// The codec, its name, its number in a record batch, and what it needs.
    const CODECS: [(Compression, &str, u8, Library); 5] = [
        (Compression::None, "none", 0, None),
        (Compression::Gzip, "gzip", 1, Some(("gzip", "libz"))),
        (Compression::Snappy, "snappy", 2, None),
        (Compression::Lz4, "lz4", 3, None),
        (Compression::Zstd, "zstd", 4, Some(("zstd", "zstd"))),
    ];

    /// What the linked librdkafka says about itself, not through this crate.
    fn builtin_features() -> String {
        let empty = rdkafka::ClientConfig::new().create_native_config().unwrap();
        empty.get("builtin.features").unwrap()
    }

    fn is_built_in(library: &str) -> bool {
        builtin_features().split(',').any(|name| name == library)
    }

    fn security_modes() -> [(&'static str, KafkaSecurityConfig, Library); 3] {
        let sasl = KafkaSaslConfig::scram_sha_512("service-user", MARKER);
        [
            ("plaintext", KafkaSecurityConfig::Plaintext, None),
            ("ssl", KafkaSecurityConfig::Tls(KafkaTlsConfig::new()), TLS),
            ("sasl_ssl", KafkaSecurityConfig::SaslSsl(sasl), TLS),
        ]
    }

    /// Holds one client to librdkafka's list and prints the cell as JSON.
    fn check(cell: &str, needed: &[Library], created: Result<(), KafkaError>) {
        let lacking: Vec<_> = needed
            .iter()
            .flatten()
            .filter(|(library, _)| !is_built_in(library))
            .collect();
        let error = created.as_ref().err().map(ToString::to_string);
        let error = error.unwrap_or_default();
        assert!(!error.contains(MARKER), "{cell} shows the password");
        println!(
            "{{\"cell\":{cell:?},\"builtin.features\":{:?},\"created\":{},\"error\":{error:?}}}",
            builtin_features(),
            created.is_ok(),
        );
        match created {
            Ok(()) => assert!(lacking.is_empty(), "{cell} was created without {lacking:?}"),
            Err(KafkaError::Config(text)) => {
                assert!(!lacking.is_empty(), "{cell}: {text}");
                assert!(text.contains("rdkafka = {"), "{cell} names no line: {text}");
                for (library, feature) in lacking {
                    assert!(
                        text.contains(library),
                        "{cell} does not name {library}: {text}"
                    );
                    assert!(text.contains(&format!("{feature:?}")), "{cell}: {text}");
                }
            }
            Err(other) => panic!("{cell}: {other:?}"),
        }
    }

    #[test]
    fn every_producer_works_or_names_the_missing_library() {
        for (protocol, security, tls) in security_modes() {
            for (codec, name, _, library) in CODECS {
                let mut config = ProducerConfig::new(vec![NOBODY.to_owned()]).compression(codec);
                config.security = security.clone();
                let cell = format!("producer {protocol} {name}");
                check(
                    &cell,
                    &[tls, library],
                    KafkaProducer::new(config.clone()).map(drop),
                );
                let config = TransactionalConfig::new(config, "bi2462-278".to_owned());
                let cell = format!("transactional producer {protocol} {name}");
                check(
                    &cell,
                    &[tls, library],
                    TransactionalProducer::new(config).map(drop),
                );
            }
        }
        // A raw property needs the library just as much as the typed one.
        let raw =
            ProducerConfig::new(vec![NOBODY.to_owned()]).with_property("Compression.Codec", "zstd");
        check(
            "producer raw zstd",
            &[CODECS[4].3],
            KafkaProducer::new(raw).map(drop),
        );
    }

    #[test]
    fn every_consumer_and_admin_works_or_names_the_missing_library() {
        for (protocol, security, tls) in security_modes() {
            let mut config = KafkaConsumerConfig::new(vec![NOBODY.to_owned()], "bi2462-278");
            config.security = security.clone();
            let cell = format!("consumer {protocol}");
            check(&cell, &[tls], KafkaConsumer::new(config).map(drop));

            let mut config = ProducerConfig::new(vec![NOBODY.to_owned()]);
            config.security = security;
            config.request_timeout = Duration::from_millis(200);
            let runtime = RuntimeBuilder::current_thread()
                .blocking_threads(1, 2)
                .build()
                .unwrap();
            let (client, admin) = runtime.block_on(async {
                let cx = Cx::current().unwrap();
                let client = KafkaClient::new(config.clone()).await.map(drop);
                let topic = KafkaNewTopic::new("bi2462-278", 1, 1).unwrap();
                let mut operation = KafkaAdmin::new(config)
                    .unwrap()
                    .create_topics(&cx, &[topic])
                    .unwrap();
                (client, operation.join().await.unwrap())
            });
            check(&format!("client {protocol}"), &[tls], client);
            let admin = match admin {
                Err(KafkaAdminError::Client(refused)) => Err(refused),
                // The client exists; only the broker is missing.
                Err(KafkaAdminError::OutcomeUnknown(_)) => Ok(()),
                other => panic!("admin {protocol}: {other:?}"),
            };
            check(&format!("admin {protocol}"), &[tls], admin);
        }
    }

    /// Creates every client with TLS and these raw properties.
    fn create_with_raw(raw: &[(&str, &str)]) -> [(&'static str, Result<(), KafkaError>); 5] {
        let brokers = vec![NOBODY.to_owned()];
        let mut producer = ProducerConfig::new(brokers.clone()).tls(KafkaTlsConfig::new());
        producer.request_timeout = Duration::from_millis(200);
        let mut consumer =
            KafkaConsumerConfig::new(brokers, "bi2462-211").tls(KafkaTlsConfig::new());
        for (key, value) in raw {
            producer = producer.with_property(*key, *value);
            consumer = consumer.with_property(*key, *value);
        }
        let transactional = TransactionalConfig::new(producer.clone(), "bi2462-211".to_owned());
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 2)
            .build()
            .unwrap();
        let (client, admin) = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let client = KafkaClient::new(producer.clone()).await.map(drop);
            let admin = match KafkaAdmin::new(producer.clone()) {
                Ok(admin) => {
                    let topic = KafkaNewTopic::new("bi2462-211", 1, 1).unwrap();
                    let mut operation = admin.create_topics(&cx, &[topic]).unwrap();
                    operation.join().await.unwrap().map(drop)
                }
                Err(refused) => Err(refused),
            };
            (client, admin)
        });
        let admin = match admin {
            Err(KafkaAdminError::Client(refused)) => Err(refused),
            // The client exists; only the broker is missing.
            Err(KafkaAdminError::OutcomeUnknown(_)) => Ok(()),
            other => panic!("admin: {other:?}"),
        };
        [
            ("producer", KafkaProducer::new(producer).map(drop)),
            (
                "transactional producer",
                TransactionalProducer::new(transactional).map(drop),
            ),
            ("consumer", KafkaConsumer::new(consumer).map(drop)),
            ("client", client),
            ("admin", admin),
        ]
    }

    /// asupersync-bi2462.211: no client is created with a raw property that
    /// switches the check of the broker's certificate off. Without TLS in
    /// librdkafka such a client fails anyway, so the project with TLS has to run
    /// this too.
    #[test]
    fn no_client_is_created_without_verification_of_the_broker() {
        for (key, value) in [
            ("enable.ssl.certificate.verification", "false"),
            ("ssl.endpoint.identification.algorithm", "none"),
        ] {
            for (client, created) in create_with_raw(&[(key, value)]) {
                match created {
                    Err(KafkaError::Config(text)) => {
                        println!("{{\"client\":{client:?},\"raw\":{key:?},\"error\":{text:?}}}");
                        assert!(text.contains(key), "{client}: {text}");
                        assert!(!text.contains("rdkafka = {"), "{client}: {text}");
                    }
                    other => panic!("{client} with {key}={value}: {other:?}"),
                }
            }
        }
    }

    /// The other raw TLS properties reach librdkafka. A certificate given as
    /// text is used: a real one is accepted, and a text that is none is refused
    /// by librdkafka. Its words name the property; the admin client never passes
    /// them on, because they can hold a value.
    #[test]
    fn a_raw_ca_certificate_is_used_by_every_client() {
        let ca = include_str!("fixtures/tls/postgres_ca.crt");
        let strict = [
            ("enable.ssl.certificate.verification", "true"),
            ("ssl.endpoint.identification.algorithm", "https"),
            ("ssl.ca.pem", ca),
        ];
        for (client, created) in create_with_raw(&strict) {
            check(&format!("{client} ssl.ca.pem"), &[TLS], created);
        }
        if TLS.is_some_and(|(library, _)| !is_built_in(library)) {
            return; // Nobody reads the text then.
        }
        for (client, created) in create_with_raw(&[("ssl.ca.pem", "no certificate")]) {
            let error = created.expect_err(client).to_string();
            println!("{{\"client\":{client:?},\"raw\":\"ssl.ca.pem\",\"error\":{error:?}}}");
            let words = match client {
                "admin" => "native administrative operation failed",
                _ => "ssl.ca.pem",
            };
            assert!(error.contains(words), "{client}: {error}");
        }
    }

    /// One request to the mock broker over a plain socket. Returns the answer
    /// from its correlation id on.
    fn ask(broker: &str, api: i16, version: i16, body: &[u8]) -> Vec<u8> {
        let mut request = [api.to_be_bytes(), version.to_be_bytes()].concat();
        request.extend(7_i32.to_be_bytes());
        put_text(&mut request, "foreign");
        request.extend(body);
        let mut socket = TcpStream::connect(broker).unwrap();
        socket.set_read_timeout(Some(LIMIT)).unwrap();
        let length = i32::try_from(request.len()).unwrap();
        socket.write_all(&length.to_be_bytes()).unwrap();
        socket.write_all(&request).unwrap();
        let mut length = [0; 4];
        socket.read_exact(&mut length).unwrap();
        let mut answer = vec![0; usize::try_from(i32::from_be_bytes(length)).unwrap()];
        socket.read_exact(&mut answer).unwrap();
        assert_eq!(answer[..4], 7_i32.to_be_bytes());
        answer
    }

    fn put_text(out: &mut Vec<u8>, text: &str) {
        out.extend(i16::try_from(text.len()).unwrap().to_be_bytes());
        out.extend(text.as_bytes());
    }

    /// The codec number of the first record batch in partition 0 of `topic`.
    fn stored_codec(broker: &str, topic: &str) -> u8 {
        let mut body = Vec::new();
        // No replica; wait 5 s for at least one byte and take at most 1 MiB.
        for number in [-1, 5_000, 1, 1 << 20] {
            body.extend(i32::to_be_bytes(number));
        }
        body.push(0);
        body.extend(1_i32.to_be_bytes());
        put_text(&mut body, topic);
        body.extend(1_i32.to_be_bytes());
        body.extend(0_i32.to_be_bytes());
        body.extend(0_i64.to_be_bytes());
        body.extend((1_i32 << 20).to_be_bytes());
        let answer = ask(broker, 1, 4, &body);
        // Correlation id, throttle time, topic count, name, partition count,
        // partition, error, two offsets, aborted transactions, length.
        let batch = &answer[4 + 4 + 4 + 2 + topic.len() + 4 + 4 + 2 + 8 + 8 + 4 + 4..];
        assert_eq!(batch[16], 2, "record batches have format 2");
        batch[22] & 7
    }

    /// Stores a batch with the one record `value`, compressed with `codec`.
    fn store_foreign_batch(broker: &str, topic: &str, codec: u8, value: &[u8; 5]) {
        // Length 11, attributes, two deltas, no key, five bytes, no headers.
        let record = [&[22, 0, 0, 0, 1, 10][..], value, &[0]].concat();
        let size = u8::try_from(record.len()).unwrap();
        let records = match codec {
            1 => {
                let level = flate2::Compression::default();
                let mut gzip = flate2::write::GzEncoder::new(Vec::new(), level);
                gzip.write_all(&record).unwrap();
                gzip.finish().unwrap()
            }
            4 => {
                // A Zstandard frame: magic number, one segment, its size, and
                // one last block that is stored as it is.
                let head = [0x28, 0xb5, 0x2f, 0xfd, 0x20, size, 1 | size << 3, 0, 0];
                [&head[..], &record].concat()
            }
            other => panic!("codec {other}"),
        };
        let mut batch = Vec::new();
        batch.extend(0_i64.to_be_bytes());
        batch.extend(i32::try_from(49 + records.len()).unwrap().to_be_bytes());
        batch.extend(0_i32.to_be_bytes());
        batch.push(2);
        // The checksum. Neither this broker nor a consumer by default reads it.
        batch.extend(0_u32.to_be_bytes());
        batch.extend([0, codec]);
        batch.extend(0_i32.to_be_bytes());
        batch.extend([0; 16]);
        batch.extend((-1_i64).to_be_bytes());
        batch.extend((-1_i16).to_be_bytes());
        batch.extend((-1_i32).to_be_bytes());
        batch.extend(1_i32.to_be_bytes());
        batch.extend(records);

        let mut body = Vec::new();
        body.extend((-1_i16).to_be_bytes());
        body.extend(1_i16.to_be_bytes());
        body.extend(5_000_i32.to_be_bytes());
        body.extend(1_i32.to_be_bytes());
        put_text(&mut body, topic);
        body.extend(1_i32.to_be_bytes());
        body.extend(0_i32.to_be_bytes());
        body.extend(i32::try_from(batch.len()).unwrap().to_be_bytes());
        body.extend(batch);
        let answer = ask(broker, 0, 3, &body);
        let error = 4 + 4 + 2 + topic.len() + 4 + 4;
        assert_eq!(
            answer[error..error + 2],
            [0, 0],
            "the broker took the batch"
        );
    }

    /// Reads the first record of `topic`, or the first error.
    async fn read_first(cx: &Cx, broker: &str, topic: &str) -> Result<Vec<u8>, KafkaError> {
        let config = KafkaConsumerConfig::new(vec![broker.to_owned()], topic)
            .auto_offset_reset(AutoOffsetReset::Earliest)
            .with_property("group.protocol", "classic");
        let consumer = KafkaConsumer::new(config).unwrap();
        consumer.subscribe(cx, &[topic]).await.unwrap();
        let first = consumer.poll(cx, LIMIT).await;
        if first.is_err() {
            let position = consumer.position(topic, 0);
            assert_ne!(position, Some(1), "an unread batch must not be skipped");
        }
        consumer.close(cx).await.unwrap();
        first.map(|record| record.expect("a record within the limit").payload)
    }

    fn on_a_mock_broker(run: impl AsyncFnOnce(&Cx, &str)) {
        let cluster = MockCluster::new(1).unwrap();
        for (_, name, _, _) in CODECS {
            cluster.create_topic(name, 1, 1).unwrap();
        }
        let broker = cluster.bootstrap_servers();
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 2)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            run(&cx, broker.as_str()).await;
        });
    }

    #[test]
    fn a_record_comes_back_through_every_codec_that_is_built_in() {
        on_a_mock_broker(async |cx, broker| {
            let value = b"the same words again and again, ".repeat(64);
            for (codec, name, number, library) in CODECS {
                if library.is_some_and(|(library, _)| !is_built_in(library)) {
                    continue; // every_producer_works_or_names_the_missing_library
                }
                let config = ProducerConfig::new(vec![broker.to_owned()]).compression(codec);
                let producer = KafkaProducer::new(config).unwrap();
                producer
                    .send(cx, name, None, &value, Some(0))
                    .await
                    .unwrap();
                assert_eq!(stored_codec(broker, name), number, "{name} on the wire");
                assert_eq!(read_first(cx, broker, name).await.unwrap(), value, "{name}");
                println!("{{\"round_trip\":{name:?},\"codec\":{number}}}");
            }
        });
    }

    #[test]
    fn a_foreign_batch_is_read_or_its_codec_is_named() {
        on_a_mock_broker(async |cx, broker| {
            for (_, name, number, library) in CODECS {
                let Some((library, feature)) = library else {
                    continue;
                };
                store_foreign_batch(broker, name, number, b"value");
                assert_eq!(stored_codec(broker, name), number);
                let read = read_first(cx, broker, name).await;
                let error = read.as_ref().err().map(ToString::to_string);
                println!(
                    "{{\"foreign_batch\":{name:?},\"read\":{},\"error\":{:?}}}",
                    read.is_ok(),
                    error.unwrap_or_default(),
                );
                match read {
                    Ok(value) => assert_eq!(value, b"value", "{name}"),
                    Err(KafkaError::Broker(text)) => {
                        assert!(!is_built_in(library), "{name}: {text}");
                        assert!(text.contains(library), "{text}");
                        assert!(text.contains(&format!("{feature:?}")), "{text}");
                    }
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
        });
    }
}
