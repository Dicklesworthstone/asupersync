//! An application that uses asupersync's Kafka clients with TLS, gzip and zstd
//! (asupersync-bi2462.278). Its manifest has the `rdkafka` line that the
//! documents recommend, and it runs the tests of
//! `tests/messaging_kafka_compression_roundtrip.rs` with the librdkafka that this
//! line gives it.

#[cfg(test)]
mod tests {
    #[test]
    fn the_documented_line_adds_tls_gzip_and_zstd() {
        let empty = rdkafka::ClientConfig::new().create_native_config().unwrap();
        let features = empty.get("builtin.features").unwrap();
        println!("{{\"builtin.features\":{features:?}}}");
        for library in ["ssl", "gzip", "zstd"] {
            assert!(features.split(',').any(|name| name == library), "{library}");
        }
    }

    /// The documents name the line of this manifest, with the version of ours.
    #[test]
    fn the_documents_name_the_line_of_this_manifest() {
        let manifest = include_str!("../Cargo.toml");
        let line = manifest
            .lines()
            .find(|line| line.starts_with("rdkafka = "))
            .unwrap();
        for (name, text) in [
            ("README.md", include_str!("../../../../README.md")),
            (
                "docs/tokio_t6_migration_packs.md",
                include_str!("../../../../docs/tokio_t6_migration_packs.md"),
            ),
            (
                "src/messaging/kafka.rs",
                include_str!("../../../../src/messaging/kafka.rs"),
            ),
        ] {
            assert!(text.contains(line), "{name} does not name: {line}");
        }
        let version = line.split("default-features").next().unwrap();
        assert!(include_str!("../../../../Cargo.toml").contains(version));
    }
}
