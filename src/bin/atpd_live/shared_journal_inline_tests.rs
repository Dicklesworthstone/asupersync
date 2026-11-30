use super::super::super::{Cli, Command};
use super::*;
use clap::Parser;

#[test]
fn shared_journal_cli_requires_explicit_catalog_and_storage_budgets() {
    let args = [
        "atpd-live",
        "serve-journaled",
        "--config",
        "receiver.json",
        "--catalog",
        "/state/catalog",
        "--max-sessions",
        "2",
        "--max-sessions-per-client",
        "1",
        "--max-session-keys",
        "8",
        "--attempts-per-session",
        "8",
        "--journal-snapshots",
        "32",
        "--journal-bytes",
        "65536",
    ];
    assert!(matches!(
        Cli::try_parse_from(args).unwrap().command,
        Command::ServeJournaled { .. }
    ));
    assert!(Cli::try_parse_from(&args[..args.len() - 2]).is_err());
    assert!(
        JournalOptions {
            journal_snapshots: 0,
            journal_bytes: 65536,
            journal_profile: FileProfile::Legacy,
        }
        .policy(64)
        .is_err()
    );
    assert!(
        JournalOptions {
            journal_snapshots: 32,
            journal_bytes: 128 * 1024 * 1024 + 1,
            journal_profile: FileProfile::Legacy,
        }
        .policy(64)
        .is_err()
    );
    assert!(
        JournalOptions {
            journal_snapshots: 32,
            journal_bytes: 65536,
            journal_profile: FileProfile::Legacy,
        }
        .policy(0)
        .is_ok()
    );
}

#[test]
fn restart_reserves_growth_for_disconnected_sessions_before_new_admission() {
    let root = tempfile::tempdir().unwrap().keep();
    let state = root.join("state");
    let inbox = root.join("inbox");
    for path in [&state, &inbox] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = state.join("catalog");
    Catalog::initialize(&path, 4, 65536).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let id = settings::selector(&"11".repeat(32)).unwrap();
    let policy = FilePolicy {
        data_bytes: 64,
        journal_bytes: 4096,
        snapshots: 16,
        profile: FileProfile::Legacy,
    };
    let (entry, _) = catalog
        .admit(
            ResumeSessionKey {
                client: id,
                nonce: [3; 32],
            },
            &inbox,
            policy,
        )
        .unwrap();
    let data = entry.data_path(&inbox);
    std::fs::write(&data, b"abc").unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = settings::InboxConfig {
        certificate_sha256: "11".repeat(32),
        directory: inbox,
        max_retained_bytes: 64,
        max_retained_entries: 3,
    };
    let inboxes = storage::load(&[config]).unwrap();
    reserve_restored(&catalog, &inboxes, 64).unwrap();
    assert_eq!(
        inboxes[&id]
            .reserve_private_file(1, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::StorageFull
    );
    assert!(reserve_restored(&catalog, &inboxes, 63).is_err());
    assert_eq!(std::fs::read(data).unwrap(), b"abc");
}

#[test]
fn shared_journal_compact_profile_is_explicit_and_uses_compact_limits() {
    let args = [
        "atpd-live",
        "serve-journaled",
        "--config",
        "receiver.json",
        "--catalog",
        "/state/catalog",
        "--max-sessions",
        "2",
        "--max-sessions-per-client",
        "1",
        "--max-session-keys",
        "8",
        "--attempts-per-session",
        "8",
        "--journal-snapshots",
        "262144",
        "--journal-bytes",
        "67108864",
    ];
    let Command::ServeJournaled { journals, .. } = Cli::try_parse_from(args).unwrap().command else {
        panic!("expected journaled command")
    };
    assert_eq!(journals.journal_profile, FileProfile::Legacy);
    assert!(journals.policy(4 * 1024 * 1024 * 1024).is_err());
    let mut compact = args.to_vec();
    compact.extend(["--journal-profile", "compact"]);
    let Command::ServeJournaled { journals, .. } =
        Cli::try_parse_from(&compact).unwrap().command
    else {
        panic!("expected journaled command")
    };
    let policy = journals.policy(4 * 1024 * 1024 * 1024).unwrap();
    assert_eq!(policy.profile, FileProfile::Compact);
    assert_eq!(policy.compact_limits().max_snapshots, 262_144);
    assert_eq!(policy.compact_limits().max_data_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(policy.storage_bytes(), 67_108_864 + 131_328);
    assert!(
        JournalOptions {
            journal_snapshots: 1_048_577,
            ..journals
        }
        .policy(64)
        .is_err()
    );
    assert!(
        JournalOptions {
            journal_bytes: 127,
            ..journals
        }
        .policy(64)
        .is_err()
    );
    *compact.last_mut().unwrap() = "unknown";
    assert!(Cli::try_parse_from(compact).is_err());
}

#[test]
fn shared_factory_creates_the_recorded_profile_and_never_recreates_partial_files() {
    use super::super::super::journal_catalog::COMPACT_INTENT_BYTES;

    for profile in [FileProfile::Legacy, FileProfile::Compact] {
        let root = tempfile::tempdir().unwrap().keep();
        let state = root.join("state");
        let inbox = root.join("inbox");
        for path in [&state, &inbox] {
            std::fs::create_dir(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = state.join("catalog");
        let policy = FilePolicy {
            data_bytes: 64,
            journal_bytes: 4096,
            snapshots: 16,
            profile,
        };
        Catalog::initialize(&path, 1, policy.storage_bytes()).unwrap();
        let catalog = Catalog::open(&path).unwrap();
        let key = ResumeSessionKey {
            client: settings::selector(&"11".repeat(32)).unwrap(),
            nonce: [3; 32],
        };
        let (entry, fresh) = catalog.admit(key, &inbox, policy).unwrap();
        let data = entry.data_path(&inbox);
        let journal = open_journal(&catalog, &entry, &data, fresh).unwrap();
        let wal = catalog.wal_path(&entry);
        let wal_bytes = std::fs::read(&wal).unwrap();
        let intent = catalog.intent_path(&entry);
        if let Some(intent) = &intent {
            assert_eq!(std::fs::metadata(intent).unwrap().len(), COMPACT_INTENT_BYTES);
            assert_eq!(wal_bytes.len(), 128);
        } else {
            assert_eq!(wal_bytes.len(), 96);
        }
        drop(journal);
        drop(catalog);
        let catalog = Catalog::open(&path).unwrap();
        let (restored, fresh) = catalog
            .admit(
                key,
                &inbox,
                FilePolicy {
                    profile: FileProfile::Legacy,
                    ..policy
                },
            )
            .unwrap();
        assert!(!fresh);
        assert_eq!(restored, entry);
        // The durable claim authorizes the profile-specific pristine opener,
        // retaining the original empty files and immutable storage ceilings.
        let inode = std::fs::metadata(&data).unwrap().ino();
        let unstarted = open_journal(&catalog, &restored, &data, fresh).unwrap();
        assert_eq!(unstarted.checkpoint().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(unstarted);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes);
        assert!(std::fs::read(&data).unwrap().is_empty());
        assert_eq!(std::fs::metadata(&data).unwrap().ino(), inode);
        if let Some(intent) = &intent {
            let retained = root.join("retained.intent");
            std::fs::rename(intent, &retained).unwrap();
            let intent_bytes = std::fs::read(&retained).unwrap();
            assert_eq!(
                open_journal(&catalog, &restored, &data, false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert!(!intent.exists());
            assert_eq!(std::fs::read(&retained).unwrap(), intent_bytes);
            assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes);
            assert!(std::fs::read(&data).unwrap().is_empty());
        }
    }
}

fn recovery_files(profile: FileProfile) -> (Arc<Catalog>, Entry, PathBuf) {
    let root = tempfile::tempdir().unwrap().keep();
    let state = root.join("state");
    let inbox = root.join("inbox");
    for path in [&state, &inbox] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = state.join("catalog");
    let policy = FilePolicy {
        data_bytes: 64,
        journal_bytes: 4096,
        snapshots: 16,
        profile,
    };
    Catalog::initialize(&path, 1, policy.storage_bytes()).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (entry, fresh) = catalog
        .admit(
            ResumeSessionKey {
                client: settings::selector(&"11".repeat(32)).unwrap(),
                nonce: [3; 32],
            },
            &inbox,
            policy,
        )
        .unwrap();
    let data = entry.data_path(&inbox);
    drop(open_journal(&catalog, &entry, &data, fresh).unwrap());
    (catalog, entry, data)
}

#[test]
fn shared_header_only_recovery_refuses_nonpristine_or_changed_histories() {
    use std::io::Write;

    for profile in [FileProfile::Legacy, FileProfile::Compact] {
        for evidence in ["data", "header", "torn", "ceilings", "intent"] {
            if evidence == "intent" && profile == FileProfile::Legacy {
                continue;
            }
            let (catalog, mut entry, data) = recovery_files(profile);
            let wal = catalog.wal_path(&entry);
            let intent = catalog.intent_path(&entry);
            match evidence {
                "data" => std::fs::write(&data, b"x").unwrap(),
                "header" => {
                    let mut bytes = std::fs::read(&wal).unwrap();
                    bytes[0] ^= 1;
                    std::fs::write(&wal, bytes).unwrap();
                }
                "torn" => std::fs::OpenOptions::new()
                    .append(true)
                    .open(&wal)
                    .unwrap()
                    .write_all(&[0])
                    .unwrap(),
                "ceilings" => entry.policy.snapshots += 1,
                "intent" => {
                    let intent = intent.as_ref().unwrap();
                    let mut bytes = std::fs::read(intent).unwrap();
                    bytes[0] = 1;
                    std::fs::write(intent, bytes).unwrap();
                }
                _ => unreachable!(),
            }
            let history = std::fs::read(&wal).unwrap();
            let payload = std::fs::read(&data).unwrap();
            let intent_bytes = intent.as_ref().map(|path| std::fs::read(path).unwrap());
            let inode = std::fs::metadata(&data).unwrap().ino();
            assert!(open_journal(&catalog, &entry, &data, false).is_err(), "{evidence}");
            assert_eq!(std::fs::read(&wal).unwrap(), history);
            assert_eq!(std::fs::read(&data).unwrap(), payload);
            assert_eq!(std::fs::metadata(&data).unwrap().ino(), inode);
            assert_eq!(
                intent.as_ref().map(|path| std::fs::read(path).unwrap()),
                intent_bytes
            );
        }
    }
}

// Independently frame an empty transfer's legal Receiving -> Finalizing history.
// Both profiles retain complete canonical records when no epoch is pending.
fn empty_finalizing_history(catalog: &Catalog, entry: &Entry) {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let mut hello = b"ATPRSM01ATPLIVE1".to_vec();
    hello.extend_from_slice(&entry.key.nonce);
    hello.extend_from_slice(&8_u32.to_be_bytes());
    hello.extend_from_slice(&entry.policy.data_bytes.to_be_bytes());
    let mut chain = Sha256::new();
    chain.update(b"asupersync.atp.live.resume.hello.v1");
    chain.update(&hello);
    let chain = chain.finalize();
    let empty = Sha256::digest([]);
    let wal = catalog.wal_path(entry);
    let header = std::fs::read(&wal).unwrap();
    let mut previous = header[header.len() - 32..].to_vec();
    let mut file = std::fs::OpenOptions::new().append(true).open(&wal).unwrap();
    for phase in [0_u8, 1] {
        let mut saved = b"ATPRCV01".to_vec();
        saved.extend_from_slice(entry.key.client.as_bytes());
        saved.extend_from_slice(&hello);
        saved.extend_from_slice(&hello);
        saved.extend_from_slice(&[0; 16]); // zero epochs and bytes
        saved.extend_from_slice(&chain);
        saved.extend_from_slice(&empty);
        saved.extend_from_slice(&empty);
        saved.extend_from_slice(&1_u32.to_be_bytes());
        saved.extend_from_slice(&4_u32.to_be_bytes());
        saved.push(phase);
        saved.extend_from_slice(&0_u32.to_be_bytes());
        let mut inner = Sha256::new();
        inner.update(b"asupersync.atp.receiver-checkpoint.v1");
        inner.update(&saved);
        saved.extend_from_slice(&inner.finalize());
        let decoded = ReceiverCheckpoint::from_canonical_bytes(&saved).unwrap();
        assert_eq!(decoded.prefix().bytes, 0);

        let mut record = u64::from(phase).to_be_bytes().to_vec();
        record.extend_from_slice(&(saved.len() as u32).to_be_bytes());
        record.extend_from_slice(&[0; 4]);
        record.extend_from_slice(&saved);
        let mut hash = Sha256::new();
        hash.update(match entry.policy.profile {
            FileProfile::Legacy => b"asupersync.atp.receiver-file-journal.v1",
            FileProfile::Compact => b"asupersync.atp.receiver-file-journal.v2",
        });
        hash.update(&previous);
        hash.update(&record);
        previous = hash.finalize().to_vec();
        record.extend_from_slice(&previous);
        file.write_all(&record).unwrap();
    }
    file.sync_all().unwrap();
}

#[test]
fn shared_finalizing_recovery_requires_the_catalog_identity_and_original_data() {
    for profile in [FileProfile::Legacy, FileProfile::Compact] {
        for evidence in ["none", "client", "nonce", "data"] {
            let (catalog, mut entry, data) = recovery_files(profile);
            empty_finalizing_history(&catalog, &entry);
            let wal = catalog.wal_path(&entry);
            let history = std::fs::read(&wal).unwrap();
            match evidence {
                "client" => entry.key.client = settings::selector(&"22".repeat(32)).unwrap(),
                "nonce" => entry.key.nonce[0] ^= 1,
                "data" => std::fs::write(&data, b"x").unwrap(),
                _ => {}
            }
            let payload = std::fs::read(&data).unwrap();
            let inodes = [&wal, &data].map(|path| {
                let metadata = std::fs::metadata(path).unwrap();
                (metadata.dev(), metadata.ino())
            });
            if evidence == "none" {
                let journal = open_journal(&catalog, &entry, &data, false).unwrap();
                let saved = journal.checkpoint().unwrap();
                assert_eq!(saved.phase(), ReceiverCheckpointPhase::Committed);
                assert_eq!(saved.committed_receipt().unwrap().prefix.bytes, 0);
                assert_eq!(saved.attempts(), 1);
                assert_eq!(saved.maximum_attempts(), 4);
                drop(journal);
                let committed = std::fs::read(&wal).unwrap();
                assert!(committed.starts_with(&history));
                assert!(committed.len() > history.len());
                drop(open_journal(&catalog, &entry, &data, false).unwrap());
                assert_eq!(std::fs::read(&wal).unwrap(), committed);
            } else {
                assert!(open_journal(&catalog, &entry, &data, false).is_err(), "{evidence}");
                assert_eq!(std::fs::read(&wal).unwrap(), history);
            }
            assert_eq!(std::fs::read(&data).unwrap(), payload);
            for (path, inode) in [&wal, &data].into_iter().zip(inodes) {
                let metadata = std::fs::metadata(path).unwrap();
                assert_eq!((metadata.dev(), metadata.ino()), inode);
            }
        }
    }
}
