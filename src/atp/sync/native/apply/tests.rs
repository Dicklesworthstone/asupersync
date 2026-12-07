use super::super::{
    NativeDirectoryStatePublication, NativeDirectorySyncSession, prepare_native_directory_mirror,
    prepare_native_directory_sync, scan_native_directory,
};
use super::*;
use crate::atp::sync::PathNormalizationRules;
use crate::runtime::RuntimeBuilder;
use crate::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::future::Future;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn native<F, Fut>(workers: usize, test: F)
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    }
    .build()
    .unwrap();
    runtime.block_on(async move {
        let cx = Cx::current().unwrap();
        crate::time::timeout(cx.now(), Duration::from_secs(15), test(cx))
            .await
            .unwrap();
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(15)));
}

// Fixtures are intentionally retained. No cleanup or deletion is performed.
fn roots(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = std::env::temp_dir().canonicalize().unwrap();
    let base = loop {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "asupersync-native-apply-{label}-{}-{sequence}",
            std::process::id(),
        ));
        match fs::create_dir(&path) {
            Ok(()) => break path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create native fixture: {error}"),
        }
    };
    let local = base.join("local");
    let remote = base.join("remote");
    let staging = base.join("staging");
    for path in [&local, &remote, &staging] {
        fs::create_dir(path).unwrap();
    }
    fs::set_permissions(&staging, Permissions::from_mode(0o700)).unwrap();
    (local, remote, staging)
}

// These tests must exercise actual device boundaries. A worker without a
// writable distinct tmpfs reports an unsupported fixture instead of passing
// a same-device substitute that cannot catch an EXDEV regression.
pub(super) fn cross_filesystem_roots(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (local, _, _) = roots(label);
    let parent = Path::new("/dev/shm")
        .canonicalize()
        .expect("unsupported cross-filesystem fixture: /dev/shm is unavailable");
    assert_ne!(
        fs::metadata(&local).unwrap().dev(),
        fs::metadata(&parent).unwrap().dev(),
        "unsupported cross-filesystem fixture: temporary files and /dev/shm share a device"
    );
    let base = loop {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "asupersync-native-volume-{label}-{}-{sequence}",
            std::process::id(),
        ));
        match fs::create_dir(&path) {
            Ok(()) => break path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("unsupported cross-filesystem fixture: {error}"),
        }
    };
    let remote = base.join("remote");
    let staging = base.join("staging");
    for path in [&remote, &staging] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
    }
    eprintln!(
        "cross-filesystem fixture local={} remote={} staging={}",
        local.display(),
        remote.display(),
        staging.display()
    );
    (local, remote, staging)
}

fn empty() -> DirectoryManifest {
    DirectoryManifest::new(PathNormalizationRules::default())
}

fn create_authorization() -> DestructiveAuthorization {
    DestructiveAuthorization {
        dry_run: false,
        ..DestructiveAuthorization::default()
    }
}

fn overwrite_authorization() -> DestructiveAuthorization {
    DestructiveAuthorization {
        allow_overwrite: true,
        allow_permission_change: true,
        ..create_authorization()
    }
}

fn delete_authorization() -> DestructiveAuthorization {
    DestructiveAuthorization {
        allow_delete: true,
        ..create_authorization()
    }
}

fn untouched(report: &NativeDirectorySyncReport, staging: &Path) {
    assert!(!report.complete);
    assert!(report.verified_baseline.is_none());
    assert!(report.staging_directory.is_none());
    assert!(
        report
            .actions
            .iter()
            .all(|receipt| { receipt.state == NativeDirectoryActionState::NotStarted })
    );
    assert_eq!(fs::read_dir(staging).unwrap().count(), 0);
}

#[test]
fn native_destination_staging_mirrors_across_devices_and_retains_original_inodes() {
    for workers in [1, 2] {
        native(workers, |cx| async move {
            let (local, remote, staging) = cross_filesystem_roots("mirror");
            fs::create_dir(local.join("nested")).unwrap();
            fs::write(local.join("nested/new"), b"new contents").unwrap();
            fs::write(local.join("shared"), b"source version").unwrap();
            fs::write(remote.join("shared"), b"original version").unwrap();
            fs::write(remote.join("extra"), b"destination-only original").unwrap();
            let shared_inode = fs::metadata(remote.join("shared")).unwrap().ino();
            let extra_inode = fs::metadata(remote.join("extra")).unwrap().ino();
            let limits = NativeDirectoryLimits::default();
            let authorization = DestructiveAuthorization {
                allow_delete: true,
                ..overwrite_authorization()
            };

            let refused = prepare_native_directory_mirror(&cx, &local, &remote, limits)
                .await
                .unwrap()
                .apply_with_quarantined_deletions(&cx, authorization, &staging)
                .await
                .unwrap();
            untouched(&refused, &staging);
            assert!(refused.failure.is_some(), "legacy policy remains explicit");

            let wrong_staging = local.parent().unwrap().join("staging");
            let refused = prepare_native_directory_mirror(&cx, &local, &remote, limits)
                .await
                .unwrap()
                .apply_with_destination_staging(&cx, authorization, &wrong_staging)
                .await
                .unwrap();
            untouched(&refused, &wrong_staging);
            assert!(!remote.join("nested").exists());
            assert_eq!(fs::read(remote.join("shared")).unwrap(), b"original version");
            assert_eq!(
                fs::read(remote.join("extra")).unwrap(),
                b"destination-only original"
            );

            let refused = prepare_native_directory_mirror(&cx, &local, &remote, limits)
                .await
                .unwrap()
                .apply_with_destination_staging(&cx, create_authorization(), &staging)
                .await
                .unwrap();
            untouched(&refused, &staging);

            let report = prepare_native_directory_mirror(&cx, &local, &remote, limits)
                .await
                .unwrap()
                .apply_with_destination_staging(&cx, authorization, &staging)
                .await
                .unwrap();
            assert!(report.complete, "{:?}", report.failure);
            assert!(report.verified_baseline.is_some());
            for root in [&local, &remote] {
                assert_eq!(fs::read(root.join("shared")).unwrap(), b"source version");
                assert_eq!(fs::read(root.join("nested/new")).unwrap(), b"new contents");
                assert!(!root.join("extra").exists());
            }
            for (name, inode, original) in [
                ("shared", shared_inode, &b"original version"[..]),
                ("extra", extra_inode, &b"destination-only original"[..]),
            ] {
                let receipt = report
                    .actions
                    .iter()
                    .find(|receipt| receipt.path.as_str() == name)
                    .unwrap();
                assert!(receipt.durable);
                let retained = receipt.quarantine_path.as_ref().unwrap();
                assert!(retained.starts_with(&staging));
                assert_eq!(fs::metadata(retained).unwrap().ino(), inode);
                assert_eq!(fs::read(retained).unwrap(), original);
            }
        });
    }
}

#[test]
fn native_destination_staging_refuses_two_destination_devices_before_any_effect() {
    native(2, |cx| async move {
        let (local, remote, staging) = cross_filesystem_roots("two-destinations");
        fs::write(local.join("left"), b"must stay local").unwrap();
        fs::write(remote.join("right"), b"must stay remote").unwrap();
        let prepared = prepare_native_directory_sync(
            &cx,
            empty(),
            &local,
            &remote,
            NativeDirectoryLimits::default(),
        )
        .await
        .unwrap();
        let report = prepared
            .apply_with_destination_staging(&cx, create_authorization(), &staging)
            .await
            .unwrap();
        untouched(&report, &staging);
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Refused { reason, .. })
                if reason.contains("every changed destination")
        ));
        assert!(!local.join("right").exists());
        assert!(!remote.join("left").exists());
        assert_eq!(fs::read(local.join("left")).unwrap(), b"must stay local");
        assert_eq!(fs::read(remote.join("right")).unwrap(), b"must stay remote");
    });
}

#[test]
fn native_destination_staging_session_persists_changes_in_either_direction() {
    native(2, |cx| async move {
        let (local, remote, remote_staging) = cross_filesystem_roots("session");
        let state = local.parent().unwrap().join("state");
        let local_staging = local.parent().unwrap().join("staging");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
        fs::write(local.join("shared"), b"first version").unwrap();
        let limits = NativeDirectoryLimits::default();
        let mut session = NativeDirectorySyncSession::create(
            &cx, &local, &remote, &state, limits, 1024 * 1024,
        )
        .await
        .unwrap();
        let refused = session
            .prepare(&cx)
            .await
            .unwrap()
            .apply(&cx, create_authorization(), &remote_staging)
            .await
            .unwrap();
        untouched(&refused.sync, &remote_staging);
        assert_eq!(session.generation(), 0);

        let sent = session
            .prepare(&cx)
            .await
            .unwrap()
            .apply_with_destination_staging(&cx, create_authorization(), &remote_staging)
            .await
            .unwrap();
        assert!(sent.sync.complete, "{:?}", sent.sync.failure);
        assert_eq!(
            sent.publication,
            NativeDirectoryStatePublication::Durable { generation: 1 }
        );
        assert_eq!(fs::read(remote.join("shared")).unwrap(), b"first version");
        drop(session);

        fs::write(remote.join("shared"), b"remote second version").unwrap();
        let mut session = NativeDirectorySyncSession::reopen(
            &cx, &local, &remote, &state, limits, 1024 * 1024,
        )
        .await
        .unwrap();
        let received = session
            .prepare(&cx)
            .await
            .unwrap()
            .apply_with_destination_staging(&cx, overwrite_authorization(), &local_staging)
            .await
            .unwrap();
        assert!(received.sync.complete, "{:?}", received.sync.failure);
        assert_eq!(
            received.publication,
            NativeDirectoryStatePublication::Durable { generation: 2 }
        );
        assert_eq!(fs::read(local.join("shared")).unwrap(), b"remote second version");
        let retained = received.sync.actions[0].quarantine_path.as_ref().unwrap();
        assert!(retained.starts_with(&local_staging));
        assert_eq!(fs::read(retained).unwrap(), b"first version");
        drop(session);
        let mut session = NativeDirectorySyncSession::reopen(
            &cx, &local, &remote, &state, limits, 1024 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(session.generation(), 2);
        assert!(session.prepare(&cx).await.unwrap().preview().is_noop());
    });
}

#[test]
fn native_apply_copies_nested_trees_both_ways_and_returns_verified_baseline() {
    for workers in [1, 2] {
        native(workers, |cx| async move {
            let (local, remote, staging) = roots("bidirectional");
            fs::create_dir_all(local.join("left/deep")).unwrap();
            fs::create_dir(local.join("empty")).unwrap();
            fs::create_dir(remote.join("right")).unwrap();
            let payload: Vec<_> = (0_u8..=255).cycle().take(1025).collect();
            fs::write(local.join("left/deep/payload"), &payload).unwrap();
            fs::write(remote.join("right/reply"), b"from remote").unwrap();
            let limits = NativeDirectoryLimits {
                buffer_bytes: 7,
                ..NativeDirectoryLimits::default()
            };
            let prepared =
                prepare_native_directory_sync(&cx, empty(), local.clone(), remote.clone(), limits)
                    .await
                    .unwrap();
            assert!(!prepared.preview().has_conflicts());
            let report = prepared
                .apply(&cx, create_authorization(), staging.clone())
                .await
                .unwrap();
            assert!(report.complete, "{:?}", report.failure);
            assert!(report.failure.is_none());
            assert!(report.actions.iter().all(|receipt| {
                receipt.state == NativeDirectoryActionState::Published && receipt.durable
            }));
            assert_eq!(fs::read(remote.join("left/deep/payload")).unwrap(), payload);
            assert_eq!(fs::read(local.join("right/reply")).unwrap(), b"from remote");
            assert!(remote.join("empty").is_dir());
            let baseline = report.verified_baseline.unwrap();
            let actual_local = scan_native_directory(&cx, local.clone(), limits)
                .await
                .unwrap();
            let actual_remote = scan_native_directory(&cx, remote.clone(), limits)
                .await
                .unwrap();
            assert_eq!(actual_local.manifest(), &baseline);
            assert_eq!(actual_remote.manifest(), &baseline);
            let prepared = prepare_native_directory_sync(&cx, baseline, local, remote, limits)
                .await
                .unwrap();
            assert!(prepared.preview().is_noop());
            let report = prepared
                .apply(&cx, create_authorization(), staging)
                .await
                .unwrap();
            assert!(report.complete);
            assert!(report.staging_directory.is_none());
            assert!(
                report
                    .actions
                    .iter()
                    .all(|receipt| { receipt.state == NativeDirectoryActionState::Unchanged })
            );
        });
    }
}

#[test]
fn native_apply_dry_run_keeps_roots_and_staging_untouched() {
    native(1, |cx| async move {
        let (local, remote, staging) = roots("dry-run");
        fs::write(local.join("file"), b"only local").unwrap();
        let prepared = prepare_native_directory_sync(
            &cx,
            empty(),
            local,
            remote.clone(),
            NativeDirectoryLimits::default(),
        )
        .await
        .unwrap();
        let report = prepared
            .apply(&cx, DestructiveAuthorization::default(), staging.clone())
            .await
            .unwrap();
        assert!(report.dry_run);
        assert!(report.failure.is_none());
        untouched(&report, &staging);
        assert!(!remote.join("file").exists());
    });
}

#[test]
fn native_apply_overwrite_needs_both_authorizations_and_retains_original_inode() {
    native(2, |cx| async move {
        let (local, remote, staging) = roots("overwrite");
        fs::write(local.join("file"), b"original").unwrap();
        fs::write(remote.join("file"), b"original").unwrap();
        fs::set_permissions(remote.join("file"), Permissions::from_mode(0o640)).unwrap();
        let limits = NativeDirectoryLimits {
            buffer_bytes: 3,
            ..NativeDirectoryLimits::default()
        };
        let baseline = scan_native_directory(&cx, local.clone(), limits)
            .await
            .unwrap()
            .manifest()
            .clone();
        let original = fs::metadata(remote.join("file")).unwrap();
        fs::write(local.join("file"), b"updated file contents").unwrap();
        for (allow_overwrite, allow_permission_change) in
            [(false, false), (true, false), (false, true)]
        {
            let prepared = prepare_native_directory_sync(
                &cx,
                baseline.clone(),
                local.clone(),
                remote.clone(),
                limits,
            )
            .await
            .unwrap();
            let report = prepared
                .apply(
                    &cx,
                    DestructiveAuthorization {
                        allow_overwrite,
                        allow_permission_change,
                        ..create_authorization()
                    },
                    staging.clone(),
                )
                .await
                .unwrap();
            assert!(matches!(
                report.failure,
                Some(NativeDirectoryError::Refused { .. })
            ));
            untouched(&report, &staging);
            assert_eq!(fs::read(remote.join("file")).unwrap(), b"original");
            assert_eq!(
                fs::metadata(remote.join("file")).unwrap().mode() & 0o777,
                0o640
            );
        }
        let prepared = prepare_native_directory_sync(&cx, baseline, local, remote.clone(), limits)
            .await
            .unwrap();
        let report = prepared
            .apply(&cx, overwrite_authorization(), staging)
            .await
            .unwrap();
        assert!(report.complete, "{:?}", report.failure);
        let receipt = &report.actions[0];
        assert_eq!(receipt.state, NativeDirectoryActionState::Published);
        assert_eq!(receipt.bytes_written, 21);
        assert!(receipt.durable);
        assert!(receipt.staged_path.is_none());
        let backup = receipt.quarantine_path.as_ref().unwrap();
        assert_eq!(fs::read(backup).unwrap(), b"original");
        let backup_metadata = fs::metadata(backup).unwrap();
        assert_eq!(backup_metadata.ino(), original.ino());
        assert_eq!(backup_metadata.mode() & 0o777, 0o640);
        let published = fs::metadata(remote.join("file")).unwrap();
        assert_eq!(published.mode() & 0o777, 0o640);
        assert_eq!(published.uid(), original.uid());
        assert_eq!(published.gid(), original.gid());
        assert_eq!(
            fs::read(remote.join("file")).unwrap(),
            b"updated file contents"
        );
    });
}

#[test]
fn native_apply_stale_source_or_destination_refuses_before_effects() {
    for change_source in [true, false] {
        native(2, move |cx| async move {
            let (local, remote, staging) = roots("stale");
            fs::write(local.join("file"), b"before").unwrap();
            let prepared = prepare_native_directory_sync(
                &cx,
                empty(),
                local.clone(),
                remote.clone(),
                NativeDirectoryLimits::default(),
            )
            .await
            .unwrap();
            if change_source {
                fs::write(local.join("file"), b"after!").unwrap();
            } else {
                fs::write(remote.join("file"), b"concurrent destination").unwrap();
            }
            let report = prepared
                .apply(&cx, overwrite_authorization(), staging.clone())
                .await
                .unwrap();
            assert!(matches!(
                report.failure,
                Some(NativeDirectoryError::Changed { .. })
            ));
            untouched(&report, &staging);
            if change_source {
                assert!(!remote.join("file").exists());
            } else {
                assert_eq!(
                    fs::read(remote.join("file")).unwrap(),
                    b"concurrent destination"
                );
            }
        });
    }
}

#[test]
fn native_apply_conflict_blocks_an_earlier_independent_copy() {
    native(1, |cx| async move {
        let (local, remote, staging) = roots("conflict");
        fs::write(local.join("a-copy"), b"would be copied").unwrap();
        fs::write(local.join("z-conflict"), b"left").unwrap();
        fs::write(remote.join("z-conflict"), b"right").unwrap();
        let prepared = prepare_native_directory_sync(
            &cx,
            empty(),
            local,
            remote.clone(),
            NativeDirectoryLimits::default(),
        )
        .await
        .unwrap();
        assert!(prepared.preview().has_conflicts());
        let report = prepared
            .apply(&cx, overwrite_authorization(), staging.clone())
            .await
            .unwrap();
        untouched(&report, &staging);
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Refused { .. })
        ));
        assert!(!remote.join("a-copy").exists());
        assert_eq!(fs::read(remote.join("z-conflict")).unwrap(), b"right");
    });
}

#[test]
fn native_apply_deletion_and_kind_change_refuse_even_with_broad_authorization() {
    for kind_change in [false, true] {
        native(2, move |cx| async move {
            let (local, remote, staging) = roots("unsupported");
            fs::write(local.join("z-existing"), b"keep original").unwrap();
            fs::write(remote.join("z-existing"), b"keep original").unwrap();
            let limits = NativeDirectoryLimits::default();
            let baseline = scan_native_directory(&cx, local.clone(), limits)
                .await
                .unwrap()
                .manifest()
                .clone();
            // Model a missing entry by retaining it elsewhere, never deleting.
            if kind_change {
                fs::rename(local.join("z-existing"), staging.join("retained-local")).unwrap();
                fs::create_dir(local.join("z-existing")).unwrap();
            } else {
                fs::rename(remote.join("z-existing"), staging.join("retained-remote")).unwrap();
            }
            fs::write(local.join("a-copy"), b"independent new file").unwrap();
            let prepared =
                prepare_native_directory_sync(&cx, baseline, local.clone(), remote.clone(), limits)
                    .await
                    .unwrap();
            let report = prepared
                .apply(
                    &cx,
                    DestructiveAuthorization::explicit_mirror_apply(),
                    staging.clone(),
                )
                .await
                .unwrap();
            assert!(!report.complete);
            assert!(report.staging_directory.is_none());
            assert!(report.verified_baseline.is_none());
            assert!(
                report
                    .actions
                    .iter()
                    .all(|receipt| { receipt.state == NativeDirectoryActionState::NotStarted })
            );
            assert!(matches!(
                report.failure,
                Some(NativeDirectoryError::Refused { .. })
            ));
            assert!(!remote.join("a-copy").exists());
            if kind_change {
                assert_eq!(
                    fs::read(remote.join("z-existing")).unwrap(),
                    b"keep original"
                );
                assert!(local.join("z-existing").is_dir());
            } else {
                assert_eq!(
                    fs::read(local.join("z-existing")).unwrap(),
                    b"keep original"
                );
                assert!(!remote.join("z-existing").exists());
            }
        });
    }
}

#[test]
fn native_quarantined_deletions_converge_both_directions_and_retain_every_inode() {
    for workers in [1, 2] {
        for deleted_locally in [false, true] {
            native(workers, move |cx| async move {
                let (local, remote, staging) = roots("quarantined-subtree");
                for root in [&local, &remote] {
                    fs::create_dir_all(root.join("retire/deep")).unwrap();
                    fs::create_dir(root.join("retire/empty")).unwrap();
                    fs::write(root.join("retire/deep/file"), b"retained original bytes").unwrap();
                    fs::write(root.join("keep"), b"common file").unwrap();
                }
                let limits = NativeDirectoryLimits {
                    buffer_bytes: 7,
                    ..NativeDirectoryLimits::default()
                };
                let baseline = scan_native_directory(&cx, local.clone(), limits)
                    .await
                    .unwrap()
                    .manifest()
                    .clone();
                let (missing, remaining) = if deleted_locally {
                    (&local, &remote)
                } else {
                    (&remote, &local)
                };
                let retained: std::collections::BTreeMap<_, _> =
                    ["retire", "retire/deep", "retire/deep/file", "retire/empty"]
                        .into_iter()
                        .map(|path| (path, fs::metadata(remaining.join(path)).unwrap().ino()))
                        .collect();
                // Simulate the user's deletion without erasing fixture data.
                fs::rename(missing.join("retire"), staging.join("observed-deletion")).unwrap();
                fs::write(remaining.join("a-new"), b"independent copy survives").unwrap();
                let prepared = prepare_native_directory_sync(
                    &cx,
                    baseline,
                    local.clone(),
                    remote.clone(),
                    limits,
                )
                .await
                .unwrap();
                assert!(!prepared.preview().has_conflicts());
                let deletion = if deleted_locally {
                    BidirectionalSyncAction::DeleteRemote
                } else {
                    BidirectionalSyncAction::DeleteLocal
                };
                assert_eq!(
                    prepared
                        .preview()
                        .decisions
                        .iter()
                        .filter(|decision| decision.action == deletion)
                        .count(),
                    4
                );
                let report = prepared
                    .apply_with_quarantined_deletions(&cx, delete_authorization(), staging.clone())
                    .await
                    .unwrap();
                assert!(report.complete, "{:?}", report.failure);
                assert!(report.failure.is_none());
                for root in [&local, &remote] {
                    assert!(!root.join("retire").exists());
                    assert_eq!(
                        fs::read(root.join("a-new")).unwrap(),
                        b"independent copy survives"
                    );
                    assert_eq!(fs::read(root.join("keep")).unwrap(), b"common file");
                }
                let recovery_root = report.staging_directory.as_ref().unwrap();
                let mut deleted = 0;
                for receipt in &report.actions {
                    if receipt.action != deletion {
                        continue;
                    }
                    deleted += 1;
                    assert_eq!(receipt.state, NativeDirectoryActionState::Quarantined);
                    assert!(receipt.durable);
                    assert_eq!(receipt.bytes_written, 0);
                    assert!(receipt.staged_path.is_none());
                    let recovered = receipt.quarantine_path.as_ref().unwrap();
                    assert_eq!(recovered.parent().unwrap(), recovery_root);
                    assert_eq!(
                        fs::metadata(recovered).unwrap().ino(),
                        retained[receipt.path.as_str()]
                    );
                    if receipt.path.as_str() == "retire/deep/file" {
                        assert_eq!(fs::read(recovered).unwrap(), b"retained original bytes");
                    } else {
                        assert!(recovered.is_dir());
                        assert_eq!(
                            fs::read_dir(recovered).unwrap().count(),
                            0,
                            "each reviewed child must retire before its directory"
                        );
                    }
                }
                assert_eq!(deleted, 4);
                let baseline = report.verified_baseline.unwrap();
                for root in [&local, &remote] {
                    let actual = scan_native_directory(&cx, root.clone(), limits)
                        .await
                        .unwrap();
                    assert_eq!(actual.manifest(), &baseline);
                }
                let prepared = prepare_native_directory_sync(&cx, baseline, local, remote, limits)
                    .await
                    .unwrap();
                assert!(prepared.preview().is_noop());
                let report = prepared
                    .apply(&cx, create_authorization(), staging)
                    .await
                    .unwrap();
                assert!(report.complete);
                assert!(report.staging_directory.is_none());
            });
        }
    }
}

#[test]
fn native_quarantined_deletions_require_consent_and_keep_dry_runs_read_only() {
    native(1, |cx| async move {
        let (local, remote, staging) = roots("quarantine-authorization");
        fs::write(local.join("file"), b"retained").unwrap();
        fs::write(remote.join("file"), b"retained").unwrap();
        let limits = NativeDirectoryLimits::default();
        let baseline = scan_native_directory(&cx, local.clone(), limits)
            .await
            .unwrap()
            .manifest()
            .clone();
        fs::rename(local.join("file"), staging.join("observed-deletion")).unwrap();
        let original = fs::metadata(remote.join("file")).unwrap().ino();
        for dry_run in [false, true] {
            let prepared = prepare_native_directory_sync(
                &cx,
                baseline.clone(),
                local.clone(),
                remote.clone(),
                limits,
            )
            .await
            .unwrap();
            let report = prepared
                .apply_with_quarantined_deletions(
                    &cx,
                    DestructiveAuthorization {
                        dry_run,
                        ..DestructiveAuthorization::default()
                    },
                    staging.clone(),
                )
                .await
                .unwrap();
            assert_eq!(report.dry_run, dry_run);
            assert!(!report.complete);
            assert!(report.staging_directory.is_none());
            assert!(report.verified_baseline.is_none());
            assert!(
                report
                    .actions
                    .iter()
                    .all(|receipt| receipt.state == NativeDirectoryActionState::NotStarted)
            );
            if dry_run {
                assert!(report.failure.is_none());
            } else {
                assert!(matches!(
                    report.failure,
                    Some(NativeDirectoryError::Refused {
                        reason: "deletion requires explicit delete authorization",
                        ..
                    })
                ));
            }
            assert_eq!(fs::metadata(remote.join("file")).unwrap().ino(), original);
            assert_eq!(fs::read(remote.join("file")).unwrap(), b"retained");
            assert_eq!(
                fs::read_dir(&staging).unwrap().count(),
                1,
                "only the retained fixture exists"
            );
        }
    });
}

#[test]
fn native_quarantined_delete_vs_edit_conflict_blocks_all_effects() {
    for deleted_locally in [false, true] {
        native(2, move |cx| async move {
            let (local, remote, staging) = roots("quarantine-conflict");
            fs::write(local.join("z-file"), b"common").unwrap();
            fs::write(remote.join("z-file"), b"common").unwrap();
            let limits = NativeDirectoryLimits::default();
            let baseline = scan_native_directory(&cx, local.clone(), limits)
                .await
                .unwrap()
                .manifest()
                .clone();
            let (missing, edited) = if deleted_locally {
                (&local, &remote)
            } else {
                (&remote, &local)
            };
            fs::rename(missing.join("z-file"), staging.join("observed-deletion")).unwrap();
            fs::write(edited.join("z-file"), b"concurrent edit must remain").unwrap();
            fs::write(missing.join("a-copy"), b"independent copy").unwrap();
            let prepared =
                prepare_native_directory_sync(&cx, baseline, local.clone(), remote.clone(), limits)
                    .await
                    .unwrap();
            assert!(prepared.preview().has_conflicts());
            let report = prepared
                .apply_with_quarantined_deletions(
                    &cx,
                    DestructiveAuthorization::explicit_mirror_apply(),
                    staging.clone(),
                )
                .await
                .unwrap();
            assert!(matches!(
                report.failure,
                Some(NativeDirectoryError::Refused { .. })
            ));
            assert!(!report.complete);
            assert!(report.staging_directory.is_none());
            assert!(
                report
                    .actions
                    .iter()
                    .all(|receipt| receipt.state == NativeDirectoryActionState::NotStarted)
            );
            assert!(!edited.join("a-copy").exists());
            assert_eq!(
                fs::read(edited.join("z-file")).unwrap(),
                b"concurrent edit must remain"
            );
            assert_eq!(fs::read_dir(staging).unwrap().count(), 1);
        });
    }
}

#[test]
fn native_quarantined_deletions_revalidate_both_sides_before_effects() {
    for recreate_absent in [false, true] {
        native(2, move |cx| async move {
            let (local, remote, staging) = roots("quarantine-stale");
            fs::write(local.join("z-file"), b"common").unwrap();
            fs::write(remote.join("z-file"), b"common").unwrap();
            let limits = NativeDirectoryLimits::default();
            let baseline = scan_native_directory(&cx, local.clone(), limits)
                .await
                .unwrap()
                .manifest()
                .clone();
            fs::rename(local.join("z-file"), staging.join("observed-deletion")).unwrap();
            fs::write(local.join("a-copy"), b"independent copy").unwrap();
            let prepared =
                prepare_native_directory_sync(&cx, baseline, local.clone(), remote.clone(), limits)
                    .await
                    .unwrap();
            let changed_path = if recreate_absent {
                local.join("z-file")
            } else {
                remote.join("z-file")
            };
            fs::write(&changed_path, b"new observation").unwrap();
            let report = prepared
                .apply_with_quarantined_deletions(&cx, delete_authorization(), staging.clone())
                .await
                .unwrap();
            assert!(matches!(
                report.failure,
                Some(NativeDirectoryError::Changed { .. })
            ));
            assert!(!report.complete);
            assert!(report.staging_directory.is_none());
            assert!(
                report
                    .actions
                    .iter()
                    .all(|receipt| receipt.state == NativeDirectoryActionState::NotStarted)
            );
            assert!(!remote.join("a-copy").exists());
            assert_eq!(fs::read(changed_path).unwrap(), b"new observation");
            assert!(remote.join("z-file").exists());
            assert_eq!(fs::read_dir(staging).unwrap().count(), 1);
        });
    }
}

#[test]
fn native_quarantined_deletion_cancellation_returns_durable_partial_recovery() {
    native(2, |cx| async move {
        let (local, remote, staging) = roots("quarantine-cancel");
        let payload = vec![0x6b; 1024 * 1024];
        for root in [&local, &remote] {
            fs::create_dir(root.join("retire")).unwrap();
            fs::write(root.join("retire/a-slow"), &payload).unwrap();
            fs::write(root.join("retire/z-first"), b"first retained inode").unwrap();
        }
        let limits = NativeDirectoryLimits {
            buffer_bytes: 1,
            ..NativeDirectoryLimits::default()
        };
        let baseline = scan_native_directory(&cx, local.clone(), limits)
            .await
            .unwrap()
            .manifest()
            .clone();
        fs::rename(local.join("retire"), staging.join("observed-deletion")).unwrap();
        let original = fs::metadata(remote.join("retire/z-first")).unwrap().ino();
        let slow_original = fs::metadata(remote.join("retire/a-slow")).unwrap().ino();
        let prepared = prepare_native_directory_sync(&cx, baseline, local, remote.clone(), limits)
            .await
            .unwrap();
        let first_index = prepared
            .preview()
            .decisions
            .iter()
            .position(|decision| decision.path.as_str() == "retire/z-first")
            .unwrap();
        let recovery = staging
            .join(format!("asupersync-sync-{}", prepared.plan_id()))
            .join(format!("previous-{first_index:08x}"));
        let owner = cx.clone();
        let ready = Arc::new(Barrier::new(2));
        let observer_ready = Arc::clone(&ready);
        let observer_path = recovery.clone();
        let observer = std::thread::spawn(move || {
            observer_ready.wait();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(metadata) = fs::metadata(&observer_path) {
                    owner.cancel_with(
                        crate::types::CancelKind::User,
                        Some("cancel after an actual native quarantine move"),
                    );
                    return metadata.ino();
                }
                assert!(
                    Instant::now() < deadline,
                    "no actual quarantine progress observed"
                );
                std::thread::yield_now();
            }
        });
        ready.wait();
        let report = prepared
            .apply_with_quarantined_deletions(&cx, delete_authorization(), staging)
            .await
            .unwrap();
        assert_eq!(observer.join().unwrap(), original);
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Checkpoint(_))
        ));
        assert!(!report.complete);
        assert!(report.verified_baseline.is_none());
        let receipt = &report.actions[first_index];
        assert_eq!(receipt.state, NativeDirectoryActionState::Quarantined);
        assert!(
            receipt.durable,
            "the in-flight rename and both directory syncs must retire"
        );
        assert_eq!(receipt.quarantine_path.as_ref(), Some(&recovery));
        assert_eq!(receipt.bytes_written, 0);
        assert!(receipt.staged_path.is_none());
        assert_eq!(fs::metadata(&recovery).unwrap().ino(), original);
        assert_eq!(fs::read(recovery).unwrap(), b"first retained inode");
        assert!(!remote.join("retire/z-first").exists());
        assert_eq!(
            fs::metadata(remote.join("retire/a-slow")).unwrap().ino(),
            slow_original
        );
        assert_eq!(fs::read(remote.join("retire/a-slow")).unwrap(), payload);
        assert!(report.actions.iter().enumerate().all(|(index, receipt)| {
            index == first_index
                || (receipt.state == NativeDirectoryActionState::NotStarted
                    && receipt.quarantine_path.is_none()
                    && !receipt.durable)
        }));
        assert_eq!(
            fs::read_dir(report.staging_directory.unwrap())
                .unwrap()
                .count(),
            1
        );
    });
}

#[test]
fn native_apply_checks_projected_union_limits_before_creating_staging() {
    native(1, |cx| async move {
        let (local, remote, staging) = roots("projected-limit");
        fs::write(local.join("left"), b"1234").unwrap();
        fs::write(remote.join("right"), b"5678").unwrap();
        let limits = NativeDirectoryLimits {
            max_total_bytes: 4,
            ..NativeDirectoryLimits::default()
        };
        let prepared =
            prepare_native_directory_sync(&cx, empty(), local.clone(), remote.clone(), limits)
                .await
                .unwrap();
        let report = prepared
            .apply(&cx, create_authorization(), staging.clone())
            .await
            .unwrap();
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Limit {
                limit: "max_total_bytes",
                ..
            })
        ));
        untouched(&report, &staging);
        assert!(!local.join("right").exists());
        assert!(!remote.join("left").exists());
    });
}

#[test]
fn native_apply_rejects_special_permission_overwrite_before_any_copy() {
    native(2, |cx| async move {
        let (local, remote, staging) = roots("special-mode");
        fs::write(local.join("z-existing"), b"old").unwrap();
        fs::write(remote.join("z-existing"), b"old").unwrap();
        let limits = NativeDirectoryLimits::default();
        let baseline = scan_native_directory(&cx, local.clone(), limits)
            .await
            .unwrap()
            .manifest()
            .clone();
        fs::set_permissions(remote.join("z-existing"), Permissions::from_mode(0o1640)).unwrap();
        fs::write(local.join("z-existing"), b"replacement").unwrap();
        fs::write(local.join("a-copy"), b"earlier decision").unwrap();
        let prepared = prepare_native_directory_sync(&cx, baseline, local, remote.clone(), limits)
            .await
            .unwrap();
        let report = prepared
            .apply(&cx, overwrite_authorization(), staging.clone())
            .await
            .unwrap();
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Refused { .. })
        ));
        untouched(&report, &staging);
        assert!(!remote.join("a-copy").exists());
        assert_eq!(fs::read(remote.join("z-existing")).unwrap(), b"old");
        assert_eq!(
            fs::metadata(remote.join("z-existing")).unwrap().mode() & 0o7777,
            0o1640
        );
    });
}

fn staged_receipt(path: &str, staged_path: &Path) -> NativeDirectoryActionReceipt {
    NativeDirectoryActionReceipt {
        path: DirectoryPath::normalize(path, PathNormalizationRules::default()).unwrap(),
        action: BidirectionalSyncAction::CopyLocalToRemote,
        state: NativeDirectoryActionState::Staged,
        bytes_written: 3,
        staged_path: Some(staged_path.to_owned()),
        quarantine_path: None,
        durable: false,
    }
}

#[test]
fn native_publication_refusal_after_quarantine_retains_both_versions_and_concurrent_file() {
    let (_local, remote, staging_path) = roots("publication-race");
    let destination_path = remote.join("file");
    let staged_path = staging_path.join("new-00000000");
    fs::write(&destination_path, b"old").unwrap();
    fs::write(&staged_path, b"new").unwrap();
    let destination = NativeRoot::open(&remote).unwrap();
    let staging = NativeRoot::open(&staging_path).unwrap();
    let staged = File::open(&staged_path).unwrap();
    let staged_stamp = metadata_stamp(&staged, &staged_path).unwrap();
    let previous = stat_at(&destination.file, "file", &destination_path)
        .unwrap()
        .unwrap();
    let mut receipt = staged_receipt("file", &staged_path);
    verify_staged(
        &staging.file,
        &staging_path,
        &staged,
        "new-00000000",
        staged_stamp,
    )
    .unwrap();
    quarantine_previous(
        &destination.file,
        "file",
        &destination_path,
        previous,
        &staging.file,
        &staging_path,
        0,
        &mut receipt,
    )
    .unwrap();
    // Real intervening creation at the destination, between the same two
    // publication phases used by apply. NOREPLACE must preserve it.
    fs::write(&destination_path, b"concurrent").unwrap();
    let error = publish_staged(
        &staging.file,
        &staging_path,
        &staged,
        "new-00000000",
        staged_stamp,
        &destination.file,
        "file",
        &destination_path,
        &mut receipt,
    )
    .unwrap_err();
    assert!(matches!(error, NativeDirectoryError::Io { source, .. }
        if source.kind() == std::io::ErrorKind::AlreadyExists));
    assert_eq!(receipt.state, NativeDirectoryActionState::Quarantined);
    assert!(!receipt.durable);
    assert_eq!(receipt.staged_path.as_ref(), Some(&staged_path));
    let backup = receipt.quarantine_path.as_ref().unwrap();
    assert_eq!(fs::read(backup).unwrap(), b"old");
    assert_eq!(fs::metadata(backup).unwrap().ino(), previous.identity.inode);
    assert_eq!(fs::read(staged_path).unwrap(), b"new");
    assert_eq!(fs::read(destination_path).unwrap(), b"concurrent");
}

#[test]
fn native_publication_rejects_a_substituted_staging_name() {
    let (_local, remote, staging_path) = roots("staging-substitution");
    let staged_path = staging_path.join("new-00000000");
    let retained_path = staging_path.join("retained-original");
    fs::write(&staged_path, b"verified").unwrap();
    let staging = NativeRoot::open(&staging_path).unwrap();
    let destination = NativeRoot::open(&remote).unwrap();
    let staged = File::open(&staged_path).unwrap();
    let expected = metadata_stamp(&staged, &staged_path).unwrap();
    fs::rename(&staged_path, &retained_path).unwrap();
    fs::write(&staged_path, b"substituted").unwrap();
    let mut receipt = staged_receipt("file", &staged_path);
    let result = publish_staged(
        &staging.file,
        &staging_path,
        &staged,
        "new-00000000",
        expected,
        &destination.file,
        "file",
        &remote.join("file"),
        &mut receipt,
    );
    assert!(matches!(result, Err(NativeDirectoryError::Changed { .. })));
    assert_eq!(receipt.state, NativeDirectoryActionState::Staged);
    assert!(!remote.join("file").exists());
    assert_eq!(fs::read(retained_path).unwrap(), b"verified");
    assert_eq!(fs::read(staged_path).unwrap(), b"substituted");
}

#[test]
fn native_apply_cancellation_after_actual_staging_progress_returns_drained_partial_receipt() {
    native(2, |cx| async move {
        let (local, remote, staging) = roots("cancel-copy");
        let payload = vec![0x5a; 1024 * 1024];
        fs::write(local.join("file"), &payload).unwrap();
        let limits = NativeDirectoryLimits {
            buffer_bytes: 1,
            ..NativeDirectoryLimits::default()
        };
        let prepared = prepare_native_directory_sync(&cx, empty(), local, remote.clone(), limits)
            .await
            .unwrap();
        let staged_path = staging
            .join(format!("asupersync-sync-{}", prepared.plan_id()))
            .join("new-00000000");
        let owner = cx.clone();
        let ready = Arc::new(Barrier::new(2));
        let observer_ready = Arc::clone(&ready);
        let observer_path = staged_path.clone();
        let observer = std::thread::spawn(move || {
            observer_ready.wait();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(metadata) = fs::metadata(&observer_path) {
                    if metadata.len() > 0 {
                        let observed_bytes = metadata.len();
                        owner.cancel_with(
                            crate::types::CancelKind::User,
                            Some("cancel during native directory copy"),
                        );
                        return observed_bytes;
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "no actual staging progress observed"
                );
                std::thread::yield_now();
            }
        });
        ready.wait();
        let report = prepared
            .apply(&cx, create_authorization(), staging)
            .await
            .unwrap();
        let observed_bytes = observer.join().unwrap();
        assert!(observed_bytes > 0 && observed_bytes < payload.len() as u64);
        assert!(!report.complete);
        assert!(report.verified_baseline.is_none());
        assert!(matches!(
            report.failure,
            Some(NativeDirectoryError::Checkpoint(_))
        ));
        let receipt = &report.actions[0];
        assert_eq!(receipt.state, NativeDirectoryActionState::Staged);
        assert!(receipt.bytes_written > 0 && receipt.bytes_written < payload.len() as u64);
        assert_eq!(receipt.staged_path.as_ref(), Some(&staged_path));
        assert_eq!(
            fs::metadata(staged_path).unwrap().len(),
            receipt.bytes_written
        );
        assert!(!receipt.durable);
        assert!(receipt.quarantine_path.is_none());
        assert!(!remote.join("file").exists());
    });
}
