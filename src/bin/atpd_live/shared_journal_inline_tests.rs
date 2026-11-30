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
        // Header-only recovery remains an explicit operation; this route must
        // never reinterpret existing files as fresh or silently switch profiles.
        assert!(open_journal(&catalog, &restored, &data, fresh).is_err());
        assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes);
        assert!(std::fs::read(&data).unwrap().is_empty());
        let unstarted = if let Some(intent) = &intent {
            ReceiverJournalFile::open_unstarted_compact(
                &wal,
                &data,
                intent,
                policy.compact_limits(),
            )
            .unwrap()
        } else {
            ReceiverJournalFile::open_unstarted(&wal, &data, policy.limits()).unwrap()
        };
        drop(unstarted);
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
