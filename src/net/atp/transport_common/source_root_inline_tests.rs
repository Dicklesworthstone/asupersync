use std::future::Future;
use std::task::{Context, Poll, Waker};

use super::super::streaming::collect_entries;
#[cfg(unix)]
use super::super::streaming::collect_entries_with_policy as public_walk;
use super::super::streaming::collect_entries_with_policy_filtered;
use super::super::{FilterRule, capture_directory_metadata_manifest_filtered};
use super::*;
use crate::cx::Cx;
use crate::types::CancelKind;

#[test]
fn cancelled_roots_refuse_on_first_poll_before_filesystem_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    let missing = root.path().join("missing");
    std::fs::write(&file, b"payload").unwrap();
    let cx = Cx::for_testing();
    cx.cancel_fast(CancelKind::User);
    for path in [root.path(), file.as_path(), missing.as_path()] {
        let mut future = Box::pin(cx.with_ambient(collect_entries(path)));
        let Poll::Ready(Err(error)) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!(
                "a cancelled root must refuse before dispatch: {}",
                path.display()
            );
        };
        assert!(error.message().contains("source operation cancelled"));
        assert!(
            error
                .message()
                .starts_with(&format!("{}: ", path.display()))
        );
    }
}

#[test]
fn denied_roots_refuse_before_existence_or_type_is_inspected() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    let missing = root.path().join("missing");
    std::fs::write(&file, b"payload").unwrap();
    let cx = Cx::for_testing().restrict::<crate::cx::cap::None>();
    for path in [root.path(), file.as_path(), missing.as_path()] {
        let mut future = Box::pin(cx.with_ambient(collect_entries(path)));
        let Poll::Ready(Err(error)) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("denied root must not dispatch: {}", path.display());
        };
        assert!(error.message().contains("[ASUP-E009]"));
    }
}

#[test]
fn masked_cancellation_allows_root_discovery_without_changing_its_shape() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("single");
    std::fs::write(&file, b"payload").unwrap();
    let cx = Cx::for_testing();
    cx.cancel_fast(CancelKind::User);
    let (name, is_directory, entries) = cx
        .masked(|| futures_lite::future::block_on(cx.with_ambient(collect_entries(&file))))
        .unwrap();
    assert_eq!(name, "single");
    assert!(!is_directory);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "single");
    assert_eq!(entries[0].abs_path, file);
    assert!(
        cx.checkpoint().is_err(),
        "masking must not clear the request"
    );
}

#[test]
fn root_job_errors_keep_exactly_one_source_prefix() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    let cause = std::fs::symlink_metadata(&missing).unwrap_err();
    let error = futures_lite::future::block_on(collect_entries(&missing)).unwrap_err();
    assert_eq!(error.message(), format!("{}: {cause}", missing.display()));
}

#[test]
fn combined_root_job_keeps_directory_sorting_and_empty_leaves() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("empty")).unwrap();
    std::fs::create_dir(root.path().join("nested")).unwrap();
    for name in ["z", "a", "nested/data"] {
        std::fs::write(root.path().join(name), b"content").unwrap();
    }
    let (_, is_directory, entries) =
        futures_lite::future::block_on(collect_entries(root.path())).unwrap();
    assert!(is_directory);
    let names: Vec<_> = entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(names, ["a", "empty", "nested/data", "z"]);
    for entry in entries {
        assert_eq!(entry.abs_path, root.path().join(entry.rel_path));
    }
}

#[test]
fn filtered_walk_prunes_nested_and_anchored_paths_without_phantom_empty_dirs() {
    let temp = tempfile::tempdir().unwrap();
    // The directory source's own name is not part of a relative filter path.
    let root = temp.path().join("target");
    for directory in [
        "target",
        "nested/target",
        "nested/now-empty",
        "nested/skip-empty",
        "kept-empty",
        "skip-empty",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    for file in [
        "keep.txt",
        "root-only.txt",
        "target/cache.bin",
        "nested/target/cache.bin",
        "nested/keep.bin",
        "nested/root-only.txt",
        "nested/now-empty/discard.tmp",
    ] {
        std::fs::write(root.join(file), b"payload").unwrap();
    }
    let filter = FilterSet::with_rules(vec![
        FilterRule::exclude("target/"),
        FilterRule::exclude("*.tmp"),
        FilterRule::exclude("/root-only.txt"),
        FilterRule::exclude("/skip-empty/"),
    ]);
    let (name, is_directory, entries) = futures_lite::future::block_on(
        collect_entries_with_policy_filtered(&root, &MetadataPolicy::default(), &filter),
    )
    .unwrap();
    assert_eq!(name, "target");
    assert!(is_directory);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.rel_path.as_str())
            .collect::<Vec<_>>(),
        [
            "keep.txt",
            "kept-empty",
            "nested/keep.bin",
            "nested/root-only.txt",
            "nested/skip-empty"
        ]
    );
    let metadata = futures_lite::future::block_on(capture_directory_metadata_manifest_filtered(
        &root,
        &MetadataPolicy::default(),
        &filter,
    ))
    .unwrap();
    assert!(
        metadata
            .entries
            .iter()
            .all(|entry| entry.rel_path == "nested")
    );
    #[cfg(unix)]
    {
        assert!(metadata.root.is_some(), "the root's metadata must remain");
        assert_eq!(
            metadata.entries.len(),
            1,
            "only the selected nested ancestor has metadata"
        );
    }
}

#[test]
fn filtered_walk_honors_include_order_and_requires_selected_ancestors() {
    let root = tempfile::tempdir().unwrap();
    for directory in ["cache/keep", "cache/drop", "nested/cache"] {
        std::fs::create_dir_all(root.path().join(directory)).unwrap();
    }
    for file in [
        "cache/keep/needed.txt",
        "cache/drop/other.txt",
        "nested/cache/other.txt",
        "public.txt",
    ] {
        std::fs::write(root.path().join(file), b"payload").unwrap();
    }
    let filter = FilterSet::parse([
        "+ /cache/",
        "+ /cache/keep/",
        "+ /cache/keep/**",
        "- cache/",
        "- /cache/**",
    ])
    .unwrap();
    let (_, _, entries) = futures_lite::future::block_on(collect_entries_with_policy_filtered(
        root.path(),
        &MetadataPolicy::default(),
        &filter,
    ))
    .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.rel_path.as_str())
            .collect::<Vec<_>>(),
        ["cache/keep/needed.txt", "public.txt"]
    );
    let no_ancestor_rescue = FilterSet::parse(["+ /cache/keep/needed.txt", "- cache/"]).unwrap();
    let (_, _, entries) = futures_lite::future::block_on(collect_entries_with_policy_filtered(
        root.path(),
        &MetadataPolicy::default(),
        &no_ancestor_rescue,
    ))
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "public.txt");
}

#[test]
fn filtered_walk_rejects_an_excluded_single_file_and_allows_an_empty_selection() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("payload.bin");
    std::fs::write(&source, b"payload").unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("*")]);
    let error = futures_lite::future::block_on(collect_entries_with_policy_filtered(
        &source,
        &MetadataPolicy::default(),
        &filter,
    ))
    .unwrap_err();
    assert!(error.message().contains("single-file source is excluded"));
    let (_, is_directory, entries) = futures_lite::future::block_on(
        collect_entries_with_policy_filtered(root.path(), &MetadataPolicy::default(), &filter),
    )
    .unwrap();
    assert!(is_directory && entries.is_empty());
    let metadata = futures_lite::future::block_on(capture_directory_metadata_manifest_filtered(
        root.path(),
        &MetadataPolicy::default(),
        &filter,
    ))
    .unwrap();
    assert!(metadata.entries.is_empty());
    #[cfg(unix)]
    assert!(metadata.root.is_some());
}

#[cfg(unix)]
#[test]
fn ignored_nodes_are_pruned_before_link_and_portable_name_checks() {
    use std::os::unix::ffi::OsStringExt;

    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("ignored")).unwrap();
    std::fs::write(root.path().join("ignored/bad:name"), b"never inspected").unwrap();
    std::fs::write(root.path().join("bad:name"), b"never inspected").unwrap();
    let non_unicode = std::ffi::OsString::from_vec(b"private-\xff.tmp".to_vec());
    std::fs::write(root.path().join(non_unicode), b"never inspected").unwrap();
    std::os::unix::fs::symlink("missing", root.path().join("private.skip")).unwrap();
    std::fs::write(root.path().join("keep.txt"), b"selected").unwrap();
    let policy = MetadataPolicy::portable();
    let filter = FilterSet::parse(["- ignored/", "- bad:*", "- *.skip", "- *.tmp"]).unwrap();
    let (_, _, entries) = futures_lite::future::block_on(collect_entries_with_policy_filtered(
        root.path(),
        &policy,
        &filter,
    ))
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "keep.txt");
    let metadata = futures_lite::future::block_on(capture_directory_metadata_manifest_filtered(
        root.path(),
        &policy,
        &filter,
    ))
    .unwrap();
    assert!(metadata.entries.is_empty());
    // Negative controls: these nodes really do violate the unfiltered policy.
    assert!(futures_lite::future::block_on(public_walk(root.path(), &policy)).is_err());
    assert!(
        futures_lite::future::block_on(capture_directory_metadata_manifest_filtered(
            root.path(),
            &policy,
            &FilterSet::new(),
        ))
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn root_symlink_variants_preserve_policy_and_observe_cancellation() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let directory = root.path().join("directory");
    let missing = root.path().join("missing");
    std::fs::write(&target, b"not opened by the walk").unwrap();
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("not-traversed"), b"outside the link leaf").unwrap();
    for (index, target) in [target, directory, missing].into_iter().enumerate() {
        let link = root.path().join(format!("link-{index}"));
        std::os::unix::fs::symlink(target, &link).unwrap();
        let (_, is_directory, entries) =
            futures_lite::future::block_on(collect_entries(&link)).unwrap();
        assert!(!is_directory);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].abs_path, link);
        let error = futures_lite::future::block_on(public_walk(&link, &MetadataPolicy::portable()))
            .unwrap_err();
        assert!(error.message().contains("metadata policy"));
        let cx = Cx::for_testing();
        cx.cancel_fast(CancelKind::User);
        let mut future = Box::pin(cx.with_ambient(collect_entries(&link)));
        let Poll::Ready(Err(error)) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("a preserved root link must not bypass cancellation");
        };
        assert!(error.message().contains("source operation cancelled"));
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_and_non_portable_root_names_keep_source_errors() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let root = tempfile::tempdir().unwrap();
    for (name, message) in [
        (
            OsString::from_vec(vec![0xff]),
            "source file name is not valid Unicode",
        ),
        (
            OsString::from("bad:name"),
            "source file name is not portable",
        ),
    ] {
        let path = root.path().join(name);
        std::fs::write(&path, b"payload").unwrap();
        let error = futures_lite::future::block_on(collect_entries(&path)).unwrap_err();
        assert!(error.message().contains(message), "{error}");
        assert!(
            error
                .message()
                .starts_with(&format!("{}: ", path.display()))
        );
    }
}

#[cfg(unix)]
#[test]
fn special_root_is_rejected_without_becoming_a_content_source() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let error = futures_lite::future::block_on(collect_entries(&socket)).unwrap_err();
    assert_eq!(
        error.message(),
        format!("{}: not a regular file or directory", socket.display())
    );
}
