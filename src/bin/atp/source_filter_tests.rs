use super::*;
use asupersync::net::atp::transport_common::FilterRule;

#[test]
fn send_exclusions_parse_repeated_patterns_without_changing_receiver_options() {
    let args = SendArgs::try_parse_from([
        "atp-send",
        "source",
        "host:8472",
        "--exclude",
        "target/",
        "--exclude",
        "*.tmp",
        "--exclude",
        "/root-only",
    ])
    .unwrap();
    let filter = send_filter(&args);
    assert!(!filter.is_included("nested/target", true));
    assert!(!filter.is_included("nested/file.tmp", false));
    assert!(!filter.is_included("root-only", false));
    assert!(filter.is_included("nested/root-only", false));
    let mut receiver_options = Vec::new();
    append_remote_receiver_options(&args, &mut receiver_options);
    assert!(
        receiver_options.is_empty(),
        "selection is local to the source"
    );
    for invalid in ["", "/", "///"] {
        assert!(
            SendArgs::try_parse_from(["atp-send", "source", "host:8472", "--exclude", invalid,])
                .is_err()
        );
    }
}

#[test]
fn excluded_explicit_source_fails_before_stdin_or_dns_for_every_transport() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("secret.tmp");
    fs::write(&source, b"excluded").unwrap();
    for transport in ["tcp", "rq", "quic", "auto"] {
        let mut argv = vec![
            "atp-send",
            source.to_str().unwrap(),
            "invalid target",
            "--transport",
            transport,
            "--exclude",
            "*.tmp",
        ];
        if transport != "tcp" {
            argv.push("--rq-auth-key-stdin");
        }
        let args = SendArgs::try_parse_from(argv).unwrap();
        let error = run_send(args).expect_err("source rejection precedes input and network work");
        assert!(error.contains("excluded"), "{transport}: {error}");
    }
}

#[test]
fn source_namespace_preflight_prunes_excluded_subtrees() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    fs::create_dir_all(source.join("target").join(DELTA_STATE_DIR)).unwrap();
    fs::write(source.join("keep.txt"), b"keep").unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("/target/")]);
    validate_user_transfer_namespace_filtered(&source, &filter).unwrap();
    let error = validate_user_transfer_namespace(&source).unwrap_err();
    assert!(error.contains("reserved ATP delta namespace"), "{error}");
    fs::create_dir(source.join(DELTA_STATE_DIR)).unwrap();
    let error = validate_user_transfer_namespace_filtered(&source, &filter).unwrap_err();
    assert!(error.contains("reserved ATP delta namespace"), "{error}");
}

#[test]
fn selective_dry_run_counts_only_selected_bytes_for_every_transport() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    fs::create_dir_all(source.join("target/deep")).unwrap();
    fs::create_dir(source.join("src")).unwrap();
    fs::write(source.join("src/keep.txt"), b"abc").unwrap();
    fs::write(source.join("src/private.txt"), b"keep private").unwrap();
    fs::write(source.join("target/deep/large.bin"), vec![0_u8; 65_536]).unwrap();
    fs::write(source.join("skip.tmp"), b"discard").unwrap();
    // Distinct bytes: a key of one repeated byte fails the entropy check.
    let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    for transport in ["tcp", "rq", "quic", "auto"] {
        let mut argv = vec![
            "atp-send",
            source.to_str().unwrap(),
            "unused target",
            "--transport",
            transport,
            "--dry-run",
            "--max-bytes",
            "3",
            "--include=/src/",
            "--include=/src/keep.txt",
            "--exclude=*",
        ];
        if transport == "rq" {
            argv.extend(["--rq-auth-key-hex", key]);
        }
        let args = SendArgs::try_parse_from(argv).unwrap();
        run_send(args).unwrap_or_else(|error| panic!("{transport}: {error}"));
    }
}

#[cfg(unix)]
#[test]
fn namespace_preflight_can_exclude_nonunicode_nodes_before_validation() {
    use std::os::unix::ffi::OsStringExt as _;
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("payload");
    fs::create_dir(&source).unwrap();
    fs::write(
        source.join(std::ffi::OsString::from_vec(vec![
            0xff, b'.', b't', b'm', b'p',
        ])),
        b"skip",
    )
    .unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("*.tmp")]);
    validate_user_transfer_namespace_filtered(&source, &filter).unwrap();
}
