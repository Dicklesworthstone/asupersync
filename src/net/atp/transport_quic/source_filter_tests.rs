//! Source selection stays ahead of QUIC packing, metadata, and delta planning.

use super::*;
use crate::net::atp::transport_common::FilterRule;
use futures_lite::future::block_on;

fn config() -> QuicConfig {
    QuicConfig::default().use_transport_authenticated_symbols()
}

fn logical_paths(prepared: &QuicPreparedSource) -> Vec<&str> {
    let mut paths = Vec::new();
    for entry in &prepared.manifest.entries {
        if entry.members.is_empty() {
            paths.push(entry.rel_path.as_str());
        } else {
            paths.extend(entry.members.iter().map(|member| member.rel_path.as_str()));
        }
    }
    paths.sort_unstable();
    paths
}

#[test]
fn filtered_quic_source_packs_only_selected_files_and_commits_selected_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    for path in ["nested", "target/deep", "only-filtered", "empty", "cache"] {
        std::fs::create_dir_all(source.join(path)).unwrap();
    }
    std::fs::write(source.join("alpha.bin"), b"ab").unwrap();
    std::fs::write(source.join("nested/beta.bin"), b"cde").unwrap();
    std::fs::write(source.join("target/deep/large.bin"), vec![1_u8; 4096]).unwrap();
    std::fs::write(source.join("only-filtered/skip.tmp"), b"ignored").unwrap();
    let filter = FilterSet::with_rules(vec![
        FilterRule::exclude("target/"),
        FilterRule::exclude("cache/"),
        FilterRule::exclude("*.tmp"),
    ]);
    let config = QuicConfig {
        max_transfer_bytes: 5,
        ..config()
    };
    let cx = Cx::for_testing();
    let prepared = block_on(prepare_source_manifest_filtered(
        &cx, &source, &config, &filter,
    ))
    .expect("excluded bytes do not count toward the transfer budget");
    assert_eq!(
        logical_paths(&prepared),
        ["alpha.bin", "empty", "nested/beta.bin"]
    );
    assert_eq!(prepared.manifest.total_bytes, 5);
    assert!(
        prepared
            .manifest
            .entries
            .iter()
            .any(|entry| entry.members.len() == 2)
    );
    let directory_paths: Vec<_> = prepared
        .manifest
        .directory_metadata
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(directory_paths, ["nested"]);
    validate_quic_manifest(&prepared.manifest, &config).unwrap();
    let roots = block_on(source_integrity_roots_filtered(
        &cx, &source, &config, &filter,
    ))
    .unwrap();
    assert_eq!(roots.0, prepared.manifest.merkle_root_hex);
    assert_eq!(roots.1, prepared.manifest.metadata_root_hex);

    std::fs::write(source.join("target/deep/large.bin"), vec![2_u8; 8192]).unwrap();
    let after = block_on(source_integrity_roots_filtered(
        &cx, &source, &config, &filter,
    ))
    .unwrap();
    assert_eq!(
        after, roots,
        "excluded content cannot change either commitment"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn filtered_quic_hardlink_alias_becomes_its_own_primary() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("a-primary.bin"), b"shared").unwrap();
    std::fs::hard_link(source.join("a-primary.bin"), source.join("b-selected.bin")).unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("/a-primary.bin")]);
    let config = QuicConfig {
        preserve_hardlinks: true,
        ..config()
    };
    let prepared = block_on(prepare_source_manifest_filtered(
        &Cx::for_testing(),
        &source,
        &config,
        &filter,
    ))
    .unwrap();
    assert_eq!(logical_paths(&prepared), ["b-selected.bin"]);
    assert_eq!(prepared.manifest.total_bytes, 6);
    let entry = &prepared.manifest.entries[0];
    assert!(entry.members.is_empty());
    assert!(entry.metadata.as_ref().unwrap().hardlink_target.is_none());
    assert_eq!(entry.sha256_hex, hex_encode(&Sha256::digest(b"shared")));
    validate_quic_manifest(&prepared.manifest, &config).unwrap();
}

#[test]
fn filtered_quic_all_excluded_directory_preserves_only_its_root() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    std::fs::create_dir_all(source.join("nested")).unwrap();
    std::fs::write(source.join("nested/skip.bin"), b"ignored").unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("*")]);
    let prepared = block_on(prepare_source_manifest_filtered(
        &Cx::for_testing(),
        &source,
        &config(),
        &filter,
    ))
    .unwrap();
    assert!(prepared.manifest.is_directory);
    assert_eq!(prepared.manifest.root_name, "payload");
    assert_eq!(prepared.manifest.total_bytes, 0);
    assert!(prepared.manifest.entries.is_empty());
    let directories = prepared.manifest.directory_metadata.as_ref().unwrap();
    assert!(directories.root.is_some());
    assert!(directories.entries.is_empty());
    validate_quic_manifest(&prepared.manifest, &config()).unwrap();
}

#[test]
fn filtered_quic_explicit_file_is_rejected_before_connecting() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("skip.bin");
    std::fs::write(&source, b"ignored").unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("*.bin")]);
    let error = block_on(send_path_with_options_filtered(
        &Cx::for_testing(),
        "127.0.0.1:9".parse().unwrap(),
        &source,
        config(),
        "filtered-sender",
        QuicSendOptions::new(),
        &filter,
    ))
    .unwrap_err();
    assert!(error.to_string().contains("excluded"), "{error}");
}

#[cfg(unix)]
#[test]
fn filtered_quic_never_validates_names_inside_an_excluded_directory() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    std::fs::create_dir_all(source.join("target")).unwrap();
    std::fs::write(source.join("target/nonportable:name"), b"ignored").unwrap();
    std::fs::write(source.join("keep.bin"), b"kept").unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("/target/")]);
    let prepared = block_on(prepare_source_manifest_filtered(
        &Cx::for_testing(),
        &source,
        &config(),
        &filter,
    ))
    .unwrap();
    assert_eq!(logical_paths(&prepared), ["keep.bin"]);
}
