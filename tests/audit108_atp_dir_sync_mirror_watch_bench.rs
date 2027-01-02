//! Integration acceptance tests for GitHub issue #108:
//! Implement ATP directory `sync`, `mirror`, `watch`, `send --explain`, and
//! live-endpoint `bench` with one shared snapshot-bound planner and real
//! transport measurements.

#![cfg(all(feature = "cli", not(target_arch = "wasm32")))]

use asupersync::atp::directory_reconcile::{
    BoundedDirectoryWatch, ReconcileBounds, ReconcileOptions, WatchSignal,
    capture_directory_snapshot,
};
#[cfg(unix)]
use nix::sys::signal::{Signal, kill};
#[cfg(unix)]
use nix::unistd::Pid;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::Duration;
use tempfile::tempdir;

fn asupersync_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_asupersync"))
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(asupersync_bin())
        .args(args)
        .output()
        .expect("spawn asupersync CLI binary")
}

fn parse_stdout_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stdout ({err}); status={:?}; stdout={:?}; stderr={:?}",
            output.status,
            text,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// The records of a watch: one JSON object per line.
fn watch_records(output: &Output) -> Vec<Value> {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err} in {line:?}")))
        .collect()
}

fn parse_stderr_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(text.trim()).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stderr ({err}); status={:?}; stdout={:?}; stderr={:?}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            text
        )
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_rel(root: &Path, rel: &str, data: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, data).expect("write test file");
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Acceptance test 1:
/// Use disposable directories with identical, changed, renamed, destination-only,
/// and conflicting entries. Compare preview with applied effects. Normal sync
/// preserves destination-only content, and a stale mirror plan refuses
/// conflicting removal.
#[test]
fn acceptance_1_disposable_dirs_preview_vs_applied_sync_preserves_and_stale_mirror_refuses() {
    let tmp = tempdir().expect("tempdir");
    let src = tmp.path().join("source");
    let dst = tmp.path().join("destination");
    fs::create_dir_all(&src).expect("create src");
    fs::create_dir_all(&dst).expect("create dst");

    // 1. Identical file
    write_rel(&src, "identical.txt", b"unchanged-content-v1");
    write_rel(&dst, "identical.txt", b"unchanged-content-v1");

    // 2. Changed file
    write_rel(&src, "changed.txt", b"new-source-version-v2");
    write_rel(&dst, "changed.txt", b"old-destination-version-v1");

    // 3. Renamed file (unique content moved from old_name.txt -> renamed_name.txt)
    let moved_bytes = b"unique-renamed-payload-9f8e7d6c";
    write_rel(&src, "renamed_name.txt", moved_bytes);
    write_rel(&dst, "old_name.txt", moved_bytes);

    // 4. Destination-only entries (top-level + nested)
    write_rel(&dst, "dst_only.txt", b"precious-destination-only-file");
    write_rel(&dst, "sub/extra.txt", b"nested-destination-only-file");

    // 5. Conflicting entry: regular file in source vs directory in destination
    write_rel(&src, "conflict_entry", b"source-file-at-conflict-path");
    write_rel(
        &dst,
        "conflict_entry/keep.txt",
        b"destination-directory-content",
    );

    let src_s = src.to_str().expect("utf8 src");
    let dst_s = dst.to_str().expect("utf8 dst");

    // Preview non-destructive sync WITHOUT --allow-updates (changed.txt is a conflict).
    let preview_ro = run_cli(&[
        "--format",
        "json",
        "atp",
        "sync",
        src_s,
        dst_s,
        "--dry-run",
        "--explain",
    ]);
    assert!(
        preview_ro.status.success(),
        "sync dry-run failed: {preview_ro:?}"
    );
    let preview_ro_json = parse_stdout_json(&preview_ro);
    let ro_decisions: BTreeMap<String, String> = preview_ro_json["decisions"]
        .as_array()
        .expect("decisions array")
        .iter()
        .map(|d| {
            (
                d["path"].as_str().unwrap().to_string(),
                d["action"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(ro_decisions.get("identical.txt").map(String::as_str), Some("preserve"));
    assert_eq!(ro_decisions.get("changed.txt").map(String::as_str), Some("conflict"));
    assert_eq!(ro_decisions.get("renamed_name.txt").map(String::as_str), Some("rename"));
    assert_eq!(ro_decisions.get("dst_only.txt").map(String::as_str), Some("preserve"));
    assert_eq!(ro_decisions.get("sub/extra.txt").map(String::as_str), Some("preserve"));
    assert_eq!(ro_decisions.get("conflict_entry").map(String::as_str), Some("conflict"));
    assert!(preview_ro_json["dry_run"].as_bool().unwrap());
    assert!(
        !preview_ro_json["explanation"]
            .as_array()
            .unwrap()
            .is_empty(),
        "dry-run --explain must include shared planner explanation"
    );
    // Dry-run must leave destination untouched.
    assert!(dst.join("old_name.txt").is_file());
    assert!(!dst.join("renamed_name.txt").exists());
    assert_eq!(
        fs::read(dst.join("changed.txt")).unwrap(),
        b"old-destination-version-v1"
    );

    // Preview sync WITH --allow-updates, then execute with its exact bound --plan-id.
    let preview_upd = run_cli(&[
        "--format",
        "json",
        "atp",
        "sync",
        src_s,
        dst_s,
        "--dry-run",
        "--allow-updates",
        "--explain",
    ]);
    assert!(preview_upd.status.success());
    let preview_upd_json = parse_stdout_json(&preview_upd);
    let sync_plan_id = preview_upd_json["plan_id"]
        .as_str()
        .expect("sync plan_id")
        .to_string();
    let upd_decisions: BTreeMap<String, String> = preview_upd_json["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["path"].as_str().unwrap().to_string(),
                d["action"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(upd_decisions.get("changed.txt").map(String::as_str), Some("update"));
    assert_eq!(upd_decisions.get("renamed_name.txt").map(String::as_str), Some("rename"));
    assert_eq!(upd_decisions.get("dst_only.txt").map(String::as_str), Some("preserve"));
    assert_eq!(upd_decisions.get("conflict_entry").map(String::as_str), Some("conflict"));

    let apply_sync = run_cli(&[
        "--format",
        "json",
        "atp",
        "sync",
        src_s,
        dst_s,
        "--allow-updates",
        "--plan-id",
        &sync_plan_id,
        "--explain",
    ]);
    assert!(
        apply_sync.status.success(),
        "sync apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply_sync.stdout),
        String::from_utf8_lossy(&apply_sync.stderr)
    );
    let apply_sync_json = parse_stdout_json(&apply_sync);
    assert_eq!(apply_sync_json["plan_id"].as_str(), Some(sync_plan_id.as_str()));
    assert_eq!(apply_sync_json["files_updated"], 1);
    assert_eq!(apply_sync_json["files_renamed"], 1);
    assert_eq!(apply_sync_json["entries_deleted"], 0);

    // Compare preview decisions against actual applied effects on disk:
    assert_eq!(
        fs::read(dst.join("identical.txt")).unwrap(),
        b"unchanged-content-v1"
    );
    assert_eq!(
        fs::read(dst.join("changed.txt")).unwrap(),
        b"new-source-version-v2"
    );
    assert!(!dst.join("old_name.txt").exists());
    assert_eq!(fs::read(dst.join("renamed_name.txt")).unwrap(), moved_bytes);
    // Normal sync MUST preserve destination-only content AND type-clash directory!
    assert_eq!(
        fs::read(dst.join("dst_only.txt")).unwrap(),
        b"precious-destination-only-file"
    );
    assert_eq!(
        fs::read(dst.join("sub/extra.txt")).unwrap(),
        b"nested-destination-only-file"
    );
    assert_eq!(
        fs::read(dst.join("conflict_entry/keep.txt")).unwrap(),
        b"destination-directory-content"
    );

    // --- Mirror mode: explicit removal gate + stale plan refusal ---
    // 1. Mirror WITHOUT --allow-deletes must refuse destructive removals.
    let mirror_no_del = run_cli(&["--format", "json", "atp", "mirror", src_s, dst_s]);
    assert!(
        !mirror_no_del.status.success(),
        "mirror without --allow-deletes must fail closed"
    );
    let no_del_err = parse_stderr_json(&mirror_no_del);
    assert_eq!(no_del_err["type"], "atp_destructive_authorization_required");
    assert!(dst.join("dst_only.txt").is_file());

    // 2. Preview authoritative mirror WITH --allow-deletes and capture its bound plan_id.
    let mirror_preview = run_cli(&[
        "--format",
        "json",
        "atp",
        "mirror",
        src_s,
        dst_s,
        "--dry-run",
        "--allow-deletes",
        "--explain",
    ]);
    assert!(mirror_preview.status.success());
    let mirror_preview_json = parse_stdout_json(&mirror_preview);
    let stale_plan_id = mirror_preview_json["plan_id"]
        .as_str()
        .expect("mirror plan_id")
        .to_string();
    assert!(
        mirror_preview_json["counts"]["delete"].as_u64().unwrap() >= 3,
        "mirror preview must explicitly list destination-only deletes: {mirror_preview_json}"
    );

    // 3. Mutate destination AFTER preview capture so the mirror plan becomes stale!
    write_rel(&dst, "dst_only.txt", b"MODIFIED-AFTER-PREVIEW-DO-NOT-DELETE");
    write_rel(&dst, "late_arrival.txt", b"added-after-preview");

    // 4. Attempting to execute the stale mirror plan MUST fail closed with zero removals.
    let mirror_stale = run_cli(&[
        "--format",
        "json",
        "atp",
        "mirror",
        src_s,
        dst_s,
        "--allow-deletes",
        "--plan-id",
        &stale_plan_id,
    ]);
    assert!(
        !mirror_stale.status.success(),
        "stale mirror plan must refuse conflicting removal"
    );
    let stale_err = parse_stderr_json(&mirror_stale);
    assert_eq!(stale_err["type"], "atp_stale_plan");
    assert_eq!(
        stale_err["context"]["expected_plan_id"].as_str(),
        Some(stale_plan_id.as_str())
    );
    assert_ne!(
        stale_err["context"]["observed_plan_id"].as_str(),
        Some(stale_plan_id.as_str())
    );
    // Zero removals occurred when stale plan was refused:
    assert_eq!(
        fs::read(dst.join("dst_only.txt")).unwrap(),
        b"MODIFIED-AFTER-PREVIEW-DO-NOT-DELETE"
    );
    assert_eq!(
        fs::read(dst.join("late_arrival.txt")).unwrap(),
        b"added-after-preview"
    );

    // 5. Capture a FRESH mirror preview and apply with its fresh bound plan_id -> exact convergence.
    let mirror_fresh_preview = run_cli(&[
        "--format",
        "json",
        "atp",
        "mirror",
        src_s,
        dst_s,
        "--dry-run",
        "--allow-deletes",
    ]);
    assert!(mirror_fresh_preview.status.success());
    let fresh_plan_id = parse_stdout_json(&mirror_fresh_preview)["plan_id"]
        .as_str()
        .expect("fresh plan_id")
        .to_string();

    let mirror_apply = run_cli(&[
        "--format",
        "json",
        "atp",
        "mirror",
        src_s,
        dst_s,
        "--allow-deletes",
        "--plan-id",
        &fresh_plan_id,
    ]);
    assert!(
        mirror_apply.status.success(),
        "fresh mirror apply failed: {mirror_apply:?}"
    );
    let mirror_apply_json = parse_stdout_json(&mirror_apply);
    assert_eq!(mirror_apply_json["converged"], true);
    assert_eq!(
        mirror_apply_json["source_snapshot_hash"],
        mirror_apply_json["destination_snapshot_hash_after"]
    );
    assert!(!dst.join("dst_only.txt").exists());
    assert!(!dst.join("late_arrival.txt").exists());
    assert!(!dst.join("sub").exists());
    assert_eq!(
        fs::read(dst.join("conflict_entry")).unwrap(),
        b"source-file-at-conflict-path"
    );
}

/// Acceptance test 2:
/// Change a file while it transfers, interrupt the watch stream, overflow its
/// queue, and restart. Require a bounded rescan, accurate conflict reports,
/// and byte-for-byte convergence after inputs stabilize.
#[test]
fn acceptance_2_mid_transfer_mutation_watch_interruption_queue_overflow_rescan_and_convergence() {
    let tmp = tempdir().expect("tempdir");
    let src = tmp.path().join("watch-src");
    let dst = tmp.path().join("watch-dst");
    let state_file = tmp.path().join("watch-state.json");
    fs::create_dir_all(&src).expect("create src");
    fs::create_dir_all(&dst).expect("create dst");

    let live_v1: Vec<u8> = (0..64 * 1024).map(|i| ((i * 13) & 0xFF) as u8).collect();
    let live_v2: Vec<u8> = (0..64 * 1024).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let live_v3: Vec<u8> = (0..72 * 1024).map(|i| ((i * 41 + 3) & 0xFF) as u8).collect();
    let expected_v1_sha = sha256_hex(&live_v1);
    let expected_v2_sha = sha256_hex(&live_v2);
    let expected_v3_sha = sha256_hex(&live_v3);

    write_rel(&src, "live.bin", &live_v1);
    write_rel(&src, "steady.txt", b"steady-content");

    let options = ReconcileOptions::sync(true, false);
    let mut watch = BoundedDirectoryWatch::open(
        src.clone(),
        dst.clone(),
        options,
        2, // Tiny bounded event queue to trigger real queue overflow
        Some(state_file.clone()),
    )
    .expect("open bounded watch");

    // Cycle 1: Mutate `live.bin` WHILE it is transferring!
    let mutated_once = Arc::new(AtomicBool::new(false));
    let mutated_flag = Arc::clone(&mutated_once);
    let v2_for_hook = live_v2.clone();
    let hook = move |rel_path: &str, src_abs: &Path| {
        if rel_path == "live.bin" && !mutated_flag.swap(true, Ordering::SeqCst) {
            fs::write(src_abs, &v2_for_hook).expect("mutate source mid-transfer");
        }
    };
    let cycle1 = watch.run_cycle(Some(&hook)).expect("watch cycle 1");
    assert!(mutated_once.load(Ordering::SeqCst));
    assert!(
        !cycle1.converged,
        "mid-transfer source mutation must prevent false convergence"
    );
    assert_eq!(cycle1.conflicts.len(), 1);
    assert_eq!(cycle1.conflicts[0].path, "live.bin");
    assert_eq!(cycle1.conflicts[0].kind, "mid_transfer_source_mutation");
    assert_eq!(
        cycle1.conflicts[0].expected_sha256.as_deref(),
        Some(expected_v1_sha.as_str())
    );
    assert_eq!(
        cycle1.conflicts[0].observed_sha256.as_deref(),
        Some(expected_v2_sha.as_str())
    );
    // Torn/stale v1 bytes must NOT have been published to dst/live.bin, while steady.txt succeeded.
    assert!(!dst.join("live.bin").exists());
    assert_eq!(fs::read(dst.join("steady.txt")).unwrap(), b"steady-content");

    // Overflow the bounded queue (capacity = 2) with 6 rapid change signals!
    write_rel(&src, "burst_1.txt", b"burst-payload-1");
    write_rel(&src, "burst_2.txt", b"burst-payload-2");
    write_rel(&src, "burst_3.txt", b"burst-payload-3");
    let mut overflow_count = 0usize;
    for idx in 0..6 {
        let accepted = watch.push_signal(WatchSignal::PathChanged {
            relative_path: format!("burst_{idx}.txt"),
        });
        if !accepted {
            overflow_count += 1;
        }
    }
    assert_eq!(overflow_count, 4, "queue capacity 2 must overflow 4 of 6 signals");
    assert_eq!(watch.checkpoint().queue_overflows_total, 4);
    assert!(watch.checkpoint().rescan_pending);

    // Interrupt the watch stream and shut it down completely (simulating process stop/crash).
    watch
        .record_interruption("simulated_stream_interruption")
        .expect("record interruption & persist checkpoint");
    drop(watch);

    // Stabilize final source state while watch is offline (missed events during outage).
    write_rel(&src, "live.bin", &live_v3);
    write_rel(&src, "post_restart.txt", b"missed-while-offline");

    // Restart watch via the REAL compiled `asupersync atp watch` CLI reading `state_file`.
    let watch_out = run_cli(&[
        "--format",
        "json",
        "atp",
        "watch",
        src.to_str().unwrap(),
        dst.to_str().unwrap(),
        "--mode",
        "sync-only",
        "--allow-updates",
        "--poll-interval-ms",
        "10",
        "--max-cycles",
        "2",
        "--state-file",
        state_file.to_str().unwrap(),
    ]);
    let records = watch_records(&watch_out);
    let (first, stopped) = (&records[0], &records[records.len() - 1]);
    assert_eq!(stopped["converged"], true);
    assert!(
        stopped["total_rescans"].as_u64().unwrap() >= 2,
        "restarted watch must execute a bounded rescan: {stopped}"
    );
    // 4 overflowed PathChanged signals (signals 2..6 on capacity-2 queue) plus
    // 1 StreamInterrupted signal pushed while the queue was still at capacity.
    assert_eq!(stopped["total_queue_overflows"], 5);
    assert!(first["bounded_rescan_executed"].as_bool().unwrap());
    assert!(first["conflicts"].as_array().unwrap().is_empty());

    // Confirm exact byte-for-byte convergence across the entire stabilized tree.
    let src_snap = capture_directory_snapshot(&src, &ReconcileBounds::default(), false).unwrap();
    let dst_snap = capture_directory_snapshot(&dst, &ReconcileBounds::default(), false).unwrap();
    assert_eq!(src_snap.snapshot_hash, dst_snap.snapshot_hash);
    assert_eq!(sha256_hex(&fs::read(dst.join("live.bin")).unwrap()), expected_v3_sha);
    assert_eq!(fs::read(dst.join("burst_1.txt")).unwrap(), b"burst-payload-1");
    assert_eq!(fs::read(dst.join("burst_2.txt")).unwrap(), b"burst-payload-2");
    assert_eq!(fs::read(dst.join("burst_3.txt")).unwrap(), b"burst-payload-3");
    assert_eq!(
        fs::read(dst.join("post_restart.txt")).unwrap(),
        b"missed-while-offline"
    );
}

/// The lines of the text output that name what a run has left alone (asupersync-orhgxy).
fn named_in_text(directory: &Path, args: &[&str]) -> Vec<String> {
    let output = Command::new(asupersync_bin())
        .current_dir(directory)
        .args(["--format", "human", "atp"])
        .args(args)
        .output()
        .expect("spawn asupersync CLI binary");
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout)
        .expect("text output")
        .lines()
        .filter(|line| {
            line.starts_with("  Conflict: ") || line.starts_with("  Symlink not copied: ")
        })
        .map(str::to_string)
        .collect()
}

#[cfg(unix)]
#[test]
fn the_text_output_names_conflicts_and_symlinks() {
    let tmp = tempdir().expect("tempdir");
    let root = tmp.path();
    // The second name would add a line of its own to the output.
    for name in ["notes.txt", "two\nlines"] {
        write_rel(root, &format!("source/{name}"), b"new");
        write_rel(root, &format!("target/{name}"), b"old");
    }
    for link in ["source/link", "source/same", "target/same"] {
        std::os::unix::fs::symlink("notes.txt", root.join(link)).expect("create a symlink");
    }

    let left_alone = [
        r#"  Conflict: "notes.txt" (destination_differs)"#,
        r#"  Conflict: "two\nlines" (destination_differs)"#,
        r#"  Symlink not copied: "link""#,
    ];
    for args in [
        &["sync", "source", "target", "--dry-run"][..],
        &["sync", "source", "target"],
        &["watch", "source", "target", "--max-cycles", "1"],
    ] {
        assert_eq!(named_in_text(root, args), left_alone, "{args:?}");
    }
    // A mirror replaces the two files. The symlink is what keeps it from converging.
    assert_eq!(
        named_in_text(root, &["mirror", "source", "target", "--allow-deletes"]),
        left_alone[2..]
    );
}

#[test]
fn the_text_output_counts_the_conflicts_after_the_twentieth() {
    let tmp = tempdir().expect("tempdir");
    for index in 0..25 {
        write_rel(tmp.path(), &format!("source/{index:02}"), b"new");
        write_rel(tmp.path(), &format!("target/{index:02}"), b"old");
    }

    let named = named_in_text(tmp.path(), &["sync", "source", "target"]);

    assert_eq!(named.len(), 21, "{named:?}");
    assert_eq!(named[19], r#"  Conflict: "19" (destination_differs)"#);
    assert_eq!(named[20], "  Conflict: 5 more, --format json names all");
}

#[test]
fn a_watch_refuses_the_state_file_of_another_pair() {
    let tmp = tempdir().expect("tempdir");
    let root = tmp.path();
    write_rel(root, "source/notes.txt", b"notes");
    fs::create_dir(root.join("elsewhere")).expect("create a directory");
    let state = root.join("state.json");
    let watch = |directory: &Path, source: &str, target: &str| {
        Command::new(asupersync_bin())
            .current_dir(directory)
            .args(["--format", "json", "atp", "watch", source, target])
            .args(["--max-cycles", "1", "--state-file"])
            .arg(&state)
            .output()
            .expect("spawn asupersync CLI binary")
    };
    let first = watch(root, "source", "target");
    assert!(first.status.success(), "{first:?}");
    let saved = fs::read(&state).expect("state file");

    let other = watch(root, "source", "other");
    assert!(!other.status.success(), "{other:?}");
    let error = parse_stderr_json(&other);
    assert_eq!(error["type"], "atp_reconcile_invalid_argument");
    let detail = error["detail"].as_str().expect("detail");
    assert!(detail.contains("belongs to a watch from"), "{detail}");
    assert!(!root.join("other").exists());
    assert_eq!(fs::read(&state).expect("state file"), saved);

    // The same pair, seen from another working directory.
    let again = watch(&root.join("elsewhere"), "../source", "../target");
    let records = watch_records(&again);
    assert_eq!(records[records.len() - 1]["total_rescans"], 2);
}

#[test]
fn a_watch_reports_only_what_is_new() {
    let tmp = tempdir().expect("tempdir");
    // Without --allow-updates this is the same conflict in each cycle.
    write_rel(tmp.path(), "source/notes.txt", b"new");
    write_rel(tmp.path(), "target/notes.txt", b"old");

    for (more, reported) in [(&[][..], 1), (&["--verbose"][..], 3)] {
        let output = Command::new(asupersync_bin())
            .current_dir(tmp.path())
            .args(["--format", "json", "atp", "watch", "source", "target"])
            .args(["--poll-interval-ms", "1", "--max-cycles", "3"])
            .args(more)
            .output()
            .expect("spawn asupersync CLI binary");
        let records = watch_records(&output);
        let (stopped, cycles) = records.split_last().expect("a record");

        assert_eq!(cycles.len(), reported, "{records:?}");
        for cycle in cycles {
            assert_eq!(cycle["event"], "cycle");
            assert_eq!(cycle["entries_changed"], 0);
            assert_eq!(cycle["conflicts"][0]["path"], "notes.txt");
        }
        assert_eq!(stopped["event"], "stopped");
        assert_eq!(stopped["reason"], "max_cycles");
        assert_eq!(stopped["cycles_executed"], 3);
        assert_eq!(stopped["converged"], false);
    }
}

/// How long a watch may take for what comes next.
#[cfg(unix)]
const WATCH_LIMIT: Duration = Duration::from_secs(30);

/// A mirror that runs until a signal, and the records it prints.
#[cfg(unix)]
struct RunningWatch {
    child: Child,
    records: mpsc::Receiver<Value>,
}

#[cfg(unix)]
impl RunningWatch {
    fn start(root: &Path, poll_interval_ms: &str) -> Self {
        let mut child = Command::new(asupersync_bin())
            .current_dir(root)
            .args(["--format", "json", "atp", "watch", "source", "target"])
            .args(["--mode", "mirror-with-deletes", "--allow-deletes"])
            .args(["--poll-interval-ms", poll_interval_ms])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn asupersync CLI binary");
        let stdout = child.stdout.take().expect("stdout of the watch");
        let (send, records) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = line.expect("read a line");
                let record = serde_json::from_str(&line).expect("one JSON object per line");
                if send.send(record).is_err() {
                    return;
                }
            }
        });
        Self { child, records }
    }

    fn next(&self) -> Value {
        self.records
            .recv_timeout(WATCH_LIMIT)
            .expect("one more record")
    }

    /// The next cycle that changed the target. One that met a file between its two scans changes
    /// nothing and is reported as well.
    fn next_change(&self) -> Value {
        loop {
            let record = self.next();
            assert_eq!(record["event"], "cycle", "{record}");
            if record["entries_changed"] != 0 {
                return record;
            }
        }
    }

    /// Sends the signal and gives the last record.
    fn stop(mut self, signal: Signal) -> Value {
        let pid = i32::try_from(self.child.id()).expect("process id");
        kill(Pid::from_raw(pid), signal).expect("signal the watch");
        let last = loop {
            let record = self.next();
            if record["event"] != "cycle" {
                break record;
            }
        };
        assert_eq!(
            self.records.recv_timeout(WATCH_LIMIT),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        let status = self.child.wait().expect("the end of the watch");
        assert_eq!(status.code(), Some(0), "{status}");
        last
    }
}

#[cfg(unix)]
impl Drop for RunningWatch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
#[test]
fn a_watch_goes_on_until_a_signal() {
    let tmp = tempdir().expect("tempdir");
    let root = tmp.path();
    write_rel(root, "source/first.txt", b"first");
    fs::create_dir(root.join("target")).expect("create the target");
    // A scan may come at any moment, so a file appears as a whole.
    let appears = |place: &str, content: &[u8]| {
        write_rel(root, "draft", content);
        fs::rename(root.join("draft"), root.join(place)).expect("put the file in place");
    };

    let watch = RunningWatch::start(root, "10");
    assert_eq!(watch.next_change()["entries_changed"], 1);
    assert_eq!(fs::read(root.join("target/first.txt")).unwrap(), b"first");

    appears("source/second.txt", b"second");
    assert_eq!(watch.next_change()["entries_changed"], 1);
    assert_eq!(fs::read(root.join("target/second.txt")).unwrap(), b"second");

    appears("target/stray.txt", b"stray");
    let deletion = watch.next_change();
    assert_eq!(deletion["entries_changed"], 1);
    assert_eq!(deletion["bytes_transferred"], 0);
    assert!(!root.join("target/stray.txt").exists());

    let stopped = watch.stop(Signal::SIGTERM);
    assert_eq!(stopped["event"], "stopped");
    assert_eq!(stopped["reason"], "signal");
    assert_eq!(stopped["converged"], true);
    assert!(stopped["cycles_executed"].as_u64().unwrap() >= 3);
}

#[cfg(unix)]
#[test]
fn a_signal_ends_the_pause_of_a_watch() {
    let tmp = tempdir().expect("tempdir");
    write_rel(tmp.path(), "source/notes.txt", b"notes");
    // One hour between two cycles, and `WATCH_LIMIT` for the last record.
    let watch = RunningWatch::start(tmp.path(), "3600000");
    assert_eq!(watch.next_change()["converged"], true);

    let stopped = watch.stop(Signal::SIGINT);
    assert_eq!(stopped["reason"], "signal");
    assert_eq!(stopped["cycles_executed"], 1);
}

/// Acceptance test 3:
/// Run the real benchmark (and `send --explain`) against a live `atp serve`
/// endpoint. Validate destination hashes, bytes, failures, and elapsed
/// intervals. A missing or unreachable endpoint cannot return measured throughput.
#[test]
fn acceptance_3_live_endpoint_benchmark_and_send_explain_validation_and_fail_closed() {
    let tmp = tempdir().expect("tempdir");

    // 1. Missing endpoint MUST fail closed without emitting model throughput or writing files.
    let missing_out_dir = tmp.path().join("bench-missing-endpoint");
    let bench_missing = run_cli(&[
        "--format",
        "json",
        "atp",
        "bench",
        "throughput",
        "--duration",
        "1",
        "--iterations",
        "2",
        "--transfer-size",
        "4096",
        "--output-dir",
        missing_out_dir.to_str().unwrap(),
    ]);
    assert!(!bench_missing.status.success());
    let missing_err = parse_stderr_json(&bench_missing);
    assert_eq!(missing_err["type"], "atp_bench_endpoint_required");
    assert_eq!(missing_err["context"]["measured"], false);
    assert!(
        !missing_out_dir.exists(),
        "missing endpoint must not create report directory"
    );

    // 2. Unreachable closed loopback port MUST fail closed with failure counts & no fake throughput.
    let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let dead_addr = dead_listener.local_addr().unwrap().to_string();
    drop(dead_listener);

    let unreach_out_dir = tmp.path().join("bench-unreachable-endpoint");
    let bench_unreach = run_cli(&[
        "--format",
        "json",
        "atp",
        "bench",
        "throughput",
        "--target",
        &dead_addr,
        "--duration",
        "5",
        "--iterations",
        "2",
        "--concurrency",
        "1",
        "--transfer-size",
        "4096",
        "--output-dir",
        unreach_out_dir.to_str().unwrap(),
    ]);
    assert!(!bench_unreach.status.success());
    let unreach_err = parse_stderr_json(&bench_unreach);
    assert_eq!(unreach_err["type"], "atp_bench_endpoint_unreachable");
    assert_eq!(unreach_err["context"]["measured"], false);
    assert_eq!(unreach_err["context"]["failed_transfers"], 2);
    assert!(!unreach_out_dir.exists());

    // 3. Start a real live `asupersync atp serve` endpoint over loopback TCP.
    let serve_data = tmp.path().join("serve-data");
    fs::create_dir_all(&serve_data).expect("create serve_data");
    let mut serve_child = Command::new(asupersync_bin())
        .args([
            "--format",
            "stream-json",
            "atp",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            serve_data.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn live atp serve");

    let serve_stdout = serve_child.stdout.take().expect("serve stdout");
    let mut reader = BufReader::new(serve_stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read serve listening announcement");
    let serve_guard = ChildGuard(Some(serve_child));

    let serve_json: Value = serde_json::from_str(line.trim()).unwrap_or_else(|err| {
        panic!("invalid atp serve announcement '{line}': {err}");
    });
    assert_eq!(serve_json["message"], "listening");
    let listen_addr = serve_json["listen_address"]
        .as_str()
        .expect("bound listen_address")
        .to_string();

    // 4. Exercise real `asupersync atp send --explain` against the live endpoint.
    let send_file = tmp.path().join("explain-payload.bin");
    let send_bytes: Vec<u8> = (0..49_152).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    fs::write(&send_file, &send_bytes).expect("write send_file");

    let send_explain = run_cli(&[
        "--format",
        "json",
        "atp",
        "send",
        send_file.to_str().unwrap(),
        &listen_addr,
        "--explain",
    ]);
    assert!(
        send_explain.status.success(),
        "send --explain failed: stdout={} stderr={}",
        String::from_utf8_lossy(&send_explain.stdout),
        String::from_utf8_lossy(&send_explain.stderr)
    );
    let send_json = parse_stdout_json(&send_explain);
    assert_eq!(send_json["committed"], true);
    assert_eq!(send_json["sha_ok"], true);
    assert_eq!(send_json["merkle_ok"], true);
    assert_eq!(send_json["bytes_sent"], 49_152);
    assert_eq!(send_json["explanation"]["measured"], true);
    assert_eq!(send_json["explanation"]["transport"], "atp-tcp-v1");
    assert_eq!(send_json["explanation"]["symbols_sent"], 0);
    assert!(
        send_json["explanation"]["measured_throughput_mbps"]
            .as_f64()
            .unwrap()
            .is_finite()
    );

    // 5. Exercise real `asupersync atp bench` against the live endpoint with independent
    //    destination SHA-256 verification under `<serve_data>/inbox`.
    let live_out_dir = tmp.path().join("bench-live-out");
    let inbox_dir = serve_data.join("inbox");
    let bench_live = run_cli(&[
        "--format",
        "json",
        "atp",
        "bench",
        "throughput",
        "--target",
        &listen_addr,
        "--duration",
        "20",
        "--iterations",
        "6",
        "--concurrency",
        "2",
        "--transfer-size",
        "32768",
        "--verify-dir",
        inbox_dir.to_str().unwrap(),
        "--output-dir",
        live_out_dir.to_str().unwrap(),
        "--detailed",
    ]);
    assert!(
        bench_live.status.success(),
        "live bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bench_live.stdout),
        String::from_utf8_lossy(&bench_live.stderr)
    );
    let bench_json = parse_stdout_json(&bench_live);
    assert_eq!(bench_json["measured"], true);
    assert_eq!(bench_json["endpoint"], listen_addr);
    assert_eq!(bench_json["total_transfers"], 6);
    assert_eq!(bench_json["succeeded_transfers"], 6);
    assert_eq!(bench_json["failed_transfers"], 0);
    assert_eq!(bench_json["total_bytes_verified"], 6 * 32_768);
    assert_eq!(bench_json["destination_hashes_verified"], 6);
    assert_eq!(bench_json["error_rate"], 0.0);
    let tput = bench_json["throughput_mbps"].as_f64().unwrap();
    assert!(tput.is_finite() && tput > 0.0, "expected positive measured throughput, got {tput}");

    // Without a folder to look into, nobody has read what arrived.
    let unseen_out_dir = tmp.path().join("bench-unseen-out");
    let bench_unseen = run_cli(&[
        "--format",
        "json",
        "atp",
        "bench",
        "throughput",
        "--target",
        &listen_addr,
        "--duration",
        "20",
        "--iterations",
        "1",
        "--concurrency",
        "1",
        "--transfer-size",
        "32768",
        "--output-dir",
        unseen_out_dir.to_str().unwrap(),
    ]);
    let unseen_json = parse_stdout_json(&bench_unseen);
    assert_eq!(unseen_json["succeeded_transfers"], 1);
    assert_eq!(unseen_json["destination_hashes_verified"], 0);

    let samples = bench_json["samples"].as_array().expect("detailed samples");
    assert_eq!(samples.len(), 6);
    for sample in samples {
        assert_eq!(sample["succeeded"], true);
        assert_eq!(sample["sha_ok"], true);
        assert_eq!(sample["merkle_ok"], true);
        assert_eq!(sample["destination_hash_verified"], true);
        assert_eq!(sample["bytes_sent"], 32_768);
        assert!(sample["elapsed_ms"].as_f64().unwrap() >= 0.0);
    }

    let report_path = live_out_dir.join("bench-report.json");
    assert!(report_path.is_file(), "measured report must be persisted on disk");
    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(persisted["measured"], true);
    assert_eq!(persisted["total_bytes_verified"], 6 * 32_768);

    drop(serve_guard);
}
