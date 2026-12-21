use super::*;
fn fixture() -> (PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap().keep();
    let catalog = root.join("state");
    let inbox = root.join("inbox");
    for path in [&catalog, &inbox] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (catalog.join("catalog.log"), inbox)
}
fn key(n: u8) -> ResumeSessionKey {
    ResumeSessionKey {
        client: NativeClientCertificateId::from_sha256([1; 32]),
        nonce: [n; 32],
    }
}
fn policy() -> FilePolicy {
    FilePolicy {
        data_bytes: 64,
        journal_bytes: 4096,
        snapshots: 16,
        profile: FileProfile::Legacy,
    }
}

#[test]
fn claims_and_retirement_survive_restart_without_reusing_names_or_budgets() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 3, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (first, fresh) = catalog.admit(key(1), &inbox, policy()).unwrap();
    assert!(fresh);
    let before = std::fs::read(&path).unwrap();
    let (again, fresh) = catalog
        .admit(
            key(1),
            &inbox,
            FilePolicy {
                data_bytes: 128,
                ..policy()
            },
        )
        .unwrap();
    assert!(!fresh);
    assert_eq!(again, first);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(catalog.retire(key(1), Retirement::Idle).unwrap());
    assert!(!catalog.retire(key(1), Retirement::Revoked).unwrap());
    drop(catalog);
    let catalog = Catalog::open(&path).unwrap();
    assert_eq!(
        catalog.admit(key(1), &inbox, policy()).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let (second, fresh) = catalog.admit(key(2), &inbox, policy()).unwrap();
    assert!(fresh);
    assert_ne!(first.data_path(&inbox), second.data_path(&inbox));
    assert_eq!(
        catalog.admit(key(3), &inbox, policy()).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert_eq!(catalog.entries()[0].retired, Some(Retirement::Idle));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), HEADER + 3 * RECORD);
    assert!(std::fs::read_dir(inbox).unwrap().next().is_none());
}

#[test]
fn exact_client_and_inbox_identity_are_part_of_the_claim() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 4, 16384).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (first, _) = catalog.admit(key(1), &inbox, policy()).unwrap();
    let other = ResumeSessionKey {
        client: NativeClientCertificateId::from_sha256([2; 32]),
        ..key(1)
    };
    let (second, _) = catalog.admit(other, &inbox, policy()).unwrap();
    assert_ne!(first.id, second.id);
    let (_, changed_directory) = fixture();
    assert!(catalog.admit(key(1), &changed_directory, policy()).is_err());
    assert_eq!(catalog.entries().len(), 2);
}

#[test]
fn missing_torn_unknown_and_exclusively_owned_history_never_becomes_empty() {
    let (path, inbox) = fixture();
    assert!(Catalog::open(&path).is_err());
    assert!(!path.exists());
    Catalog::initialize(&path, 2, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    assert!(Catalog::open(&path).is_err());
    assert!(Catalog::initialize(&path, 2, 8192).is_err());
    catalog.admit(key(1), &inbox, policy()).unwrap();
    drop(catalog);
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0]).unwrap();
    file.sync_all().unwrap();
    let broken = std::fs::read(&path).unwrap();
    assert!(Catalog::open(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), broken);
    let (other, _) = fixture();
    Catalog::initialize(&other, 2, 8192).unwrap();
    std::fs::write(other.parent().unwrap().join("untracked"), b"keep").unwrap();
    assert!(Catalog::open(&other).is_err());
}

#[test]
fn append_uncertainty_poison_is_sticky_but_admission_limits_are_not() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 2, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    catalog.admit(key(1), &inbox, policy()).unwrap();
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0]).unwrap();
    file.sync_all().unwrap();
    assert!(catalog.retire(key(1), Retirement::LocalFailure).is_err());
    assert!(catalog.failed());
    assert!(catalog.admit(key(2), &inbox, policy()).is_err());
    assert!(catalog.admit(key(1), &inbox, policy()).is_err());
    assert_eq!(catalog.entries().len(), 1);
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 1, 4096).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    catalog.admit(key(1), &inbox, policy()).unwrap();
    assert!(catalog.admit(key(2), &inbox, policy()).is_err());
    assert!(!catalog.failed());
    assert!(!catalog.admit(key(1), &inbox, policy()).unwrap().1);
}

#[test]
fn directory_census_accepts_only_bounded_claimed_wals() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 2, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (entry, _) = catalog.admit(key(1), &inbox, policy()).unwrap();
    let wal = catalog.wal_path(&entry);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&wal)
        .unwrap();
    drop(catalog);
    // A header-only/empty claimed WAL is not validated here. Admission must
    // still refuse it through ReceiverJournalFile::open_existing, never recreate it.
    assert!(Catalog::open(&path).is_ok());
    OpenOptions::new()
        .write(true)
        .open(&wal)
        .unwrap()
        .set_len(4097)
        .unwrap();
    assert!(Catalog::open(&path).is_err());
}

#[test]
fn decoding_rejects_changed_checksums_and_nonprivate_catalogs() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 2, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    catalog.admit(key(1), &inbox, policy()).unwrap();
    drop(catalog);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Catalog::open(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(HEADER + 56)).unwrap();
    file.write_all(&[99]).unwrap();
    file.sync_all().unwrap();
    let corrupted = std::fs::read(&path).unwrap();
    assert!(Catalog::open(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), corrupted);
}

/// GH #77 item 3 (br-asupersync-7nw4jf): a reboot can renumber the device
/// a directory lives on. A catalog whose recorded device numbers all
/// changed (the catalog directory in the header, the inbox in its entry)
/// still reopens and re-admits its key, because the inodes match.
#[test]
fn recorded_device_numbers_changed_by_a_reboot_do_not_refuse_the_catalog() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 2, 8192).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (first, _) = catalog.admit(key(1), &inbox, policy()).unwrap();
    drop(catalog);
    let renumbered = u64::MAX.to_be_bytes();
    let mut bytes = std::fs::read(&path).unwrap();
    let header = HEADER as usize;
    bytes[24..32].copy_from_slice(&renumbered);
    let mut previous = checksum(&[], &bytes[..48]);
    bytes[48..header].copy_from_slice(&previous);
    for record in bytes[header..].chunks_mut(RECORD as usize) {
        record[88..96].copy_from_slice(&renumbered);
        previous = checksum(&previous, &record[..BODY]);
        record[BODY..].copy_from_slice(&previous);
    }
    std::fs::write(&path, &bytes).unwrap();
    let catalog = Catalog::open(&path).expect("the recorded inodes still match");
    assert_eq!(catalog.entries()[0].directory.0, u64::MAX);
    let (again, fresh) = catalog
        .admit(key(1), &inbox, policy())
        .expect("the same inbox on a renumbered device");
    assert!(!fresh);
    assert_eq!(again.id, first.id);
}

#[test]
fn selective_revocation_reopens_as_a_durable_tombstone_without_retiring_a_sibling() {
    let (path, inbox) = fixture();
    Catalog::initialize(&path, 4, 16384).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    catalog.admit(key(1), &inbox, policy()).unwrap();
    let (sibling, _) = catalog.admit(key(2), &inbox, policy()).unwrap();
    assert!(catalog.retire(key(1), Retirement::SessionRevoked).unwrap());
    let history = std::fs::read(&path).unwrap();
    drop(catalog);
    let reopened = Catalog::open(&path).unwrap();
    assert_eq!(
        reopened.admit(key(1), &inbox, policy()).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
    );
    let (again, fresh) = reopened.admit(key(2), &inbox, policy()).unwrap();
    assert!(!fresh);
    assert_eq!(again, sibling);
    let retired = reopened
        .entries()
        .into_iter()
        .find(|entry| entry.key == key(1))
        .unwrap();
    assert_eq!(retired.retired, Some(Retirement::SessionRevoked));
    assert_eq!(Retirement::SessionRevoked.label(), "session_revoked");
    assert_eq!(std::fs::read(&path).unwrap(), history);
}

#[test]
fn compact_claims_keep_their_profile_and_charge_intent_storage_across_restart() {
    let (path, inbox) = fixture();
    let compact = FilePolicy {
        profile: FileProfile::Compact,
        ..policy()
    };
    // Exactly one legacy WAL and one compact WAL plus its two intent slots fit.
    Catalog::initialize(&path, 3, policy().journal_bytes + compact.storage_bytes()).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (legacy, _) = catalog.admit(key(1), &inbox, policy()).unwrap();
    let (entry, fresh) = catalog.admit(key(2), &inbox, compact).unwrap();
    assert!(fresh);
    assert!(catalog.intent_path(&legacy).is_none());
    assert_eq!(
        catalog.intent_path(&entry).unwrap().file_name().unwrap(),
        "transfer-0000000000000001.intent"
    );
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes[HEADER as usize + 125], 0);
    assert_eq!(bytes[(HEADER + RECORD) as usize + 125], 1);
    assert_eq!(
        catalog.admit(key(3), &inbox, policy()).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert!(!catalog.failed());
    drop(catalog);
    let catalog = Catalog::open(&path).unwrap();
    // A daemon restart with legacy CLI defaults cannot change an existing key.
    let (again, fresh) = catalog.admit(key(2), &inbox, policy()).unwrap();
    assert!(!fresh);
    assert_eq!(again, entry);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    catalog.retire(key(2), Retirement::Idle).unwrap();
    drop(catalog);
    let catalog = Catalog::open(&path).unwrap();
    assert_eq!(catalog.entries()[1].policy.profile, FileProfile::Compact);
    assert_eq!(
        catalog.admit(key(3), &inbox, policy()).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
}

#[test]
fn compact_intent_is_reserved_before_claim_or_file_creation() {
    let (path, inbox) = fixture();
    let compact = FilePolicy {
        profile: FileProfile::Compact,
        ..policy()
    };
    Catalog::initialize(&path, 1, compact.storage_bytes() - 1).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        catalog.admit(key(1), &inbox, compact).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(catalog.entries().is_empty());
    assert!(std::fs::read_dir(&inbox).unwrap().next().is_none());
    assert_eq!(std::fs::read_dir(catalog.parent()).unwrap().count(), 1);
}

#[test]
fn compact_census_accepts_only_its_claimed_private_bounded_intent() {
    use asupersync::net::atp::sdk::native_auth::live::commit::resume::receiver_journal::file::ReceiverJournalFile;

    let (path, inbox) = fixture();
    let compact = FilePolicy {
        profile: FileProfile::Compact,
        ..policy()
    };
    Catalog::initialize(&path, 1, compact.storage_bytes()).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    let (entry, _) = catalog.admit(key(1), &inbox, compact).unwrap();
    let intent = catalog.intent_path(&entry).unwrap();
    let journal = ReceiverJournalFile::create_new_compact(
        &catalog.wal_path(&entry),
        &entry.data_path(&inbox),
        &intent,
        entry.policy.compact_limits(),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&intent).unwrap().len(),
        COMPACT_INTENT_BYTES
    );
    drop(journal);
    drop(catalog);
    assert!(Catalog::open(&path).is_ok());
    std::fs::set_permissions(&intent, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Catalog::open(&path).is_err());
    std::fs::set_permissions(&intent, std::fs::Permissions::from_mode(0o600)).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&intent)
        .unwrap()
        .set_len(COMPACT_INTENT_BYTES + 1)
        .unwrap();
    assert!(Catalog::open(&path).is_err());

    let (path, inbox) = fixture();
    Catalog::initialize(&path, 1, policy().storage_bytes()).unwrap();
    let catalog = Catalog::open(&path).unwrap();
    catalog.admit(key(1), &inbox, policy()).unwrap();
    let unexpected = catalog.parent().join("transfer-0000000000000000.intent");
    std::fs::write(&unexpected, b"unclaimed").unwrap();
    drop(catalog);
    assert!(Catalog::open(&path).is_err());
    assert_eq!(std::fs::read(unexpected).unwrap(), b"unclaimed");
}

#[test]
fn unknown_profiles_and_retirement_profile_changes_are_refused() {
    for (offset, marker, retire) in [(125, 2, false), (126, 1, false), (125, 1, true)] {
        let (path, inbox) = fixture();
        Catalog::initialize(&path, 1, COMPACT_INTENT_BYTES + policy().journal_bytes).unwrap();
        let catalog = Catalog::open(&path).unwrap();
        catalog.admit(key(1), &inbox, policy()).unwrap();
        if retire {
            catalog.retire(key(1), Retirement::Idle).unwrap();
        }
        drop(catalog);
        let mut bytes = std::fs::read(&path).unwrap();
        // Recompute the checksum so this exercises semantic validation.
        let mut previous: [u8; 32] = bytes[48..HEADER as usize].try_into().unwrap();
        for (index, record) in bytes[HEADER as usize..]
            .chunks_mut(RECORD as usize)
            .enumerate()
        {
            if index == usize::from(retire) {
                record[offset] = marker;
            }
            previous = checksum(&previous, &record[..BODY]);
            record[BODY..].copy_from_slice(&previous);
        }
        std::fs::write(&path, &bytes).unwrap();
        assert!(Catalog::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}
