//! The commands of `asupersync atp` that need only files, and those that the `atp` program shares.

use crate::cli_contrast::{Answer, Ask, Place, Row, fixed, row};
use crate::workspace::{events, shorter_trace, trace, two_traces};
use asupersync::atp::identity::directory::{DeviceRecord, PeerDirectory, PeerRecord};
use asupersync::atp::manifest::{HashAlgorithm, Manifest};
use asupersync::atp::object::{ContentId, MetadataPolicy, Object, ObjectGraph};
use asupersync::atp::proof::serde_types::SerializableContentId;
use asupersync::atp::proof::{
    AtpProofBundle, AtpProofBundleBuilder, AtpReplayPointer, ChunkBitmap, PeerIdentityInfo,
    TransferJournal, TransferPathSummary,
};
use asupersync::atp::verifier::{VerificationEvidence, VerificationStage};
use asupersync::lab::crashpack::{
    CrashpackBuilder, TransferOracleResult, TransferViolation, ViolationSeverity,
};
use asupersync::lab::oracle::OracleStats;
use asupersync::net::atp::protocol::PeerId;
use asupersync::trace::replay::{CompactRegionId, ReplayEvent};
use asupersync::trace::{TraceBuffer, TraceEvent};
use asupersync::types::Time;
use serde_json::json;
use std::collections::BTreeMap;

/// The evidence of a transfer of eight chunks.
fn bundle(received: u64) -> AtpProofBundle {
    let file = Object::file(b"eight chunks".to_vec());
    let roots = vec![file.id.clone()];
    let mut graph = ObjectGraph::new();
    graph.add_root(file).expect("an object graph");
    let manifest = Manifest::from_graph(&graph, MetadataPolicy::default()).expect("a manifest");
    let mut chunks = ChunkBitmap::new(8);
    for chunk in 0..received {
        chunks.mark_received(chunk);
    }
    let checked = |stage| VerificationEvidence {
        stage,
        summary: "checked".to_owned(),
        digest: None,
    };
    AtpProofBundleBuilder::new("transfer-1")
        .manifest_root(manifest.merkle_root)
        .object_roots(roots)
        .chunk_hash_algorithm(HashAlgorithm::Sha256)
        .chunk_bitmap(chunks)
        .peer_identity(PeerIdentityInfo {
            source_peer_id: "alice".to_owned(),
            destination_peer_id: "bob".to_owned(),
            auth_method: "ed25519".to_owned(),
            key_fingerprints: vec!["fingerprint".to_owned()],
            authenticated_at_micros: 1_000,
            mutual_auth: true,
        })
        .path_summary(TransferPathSummary {
            primary_protocol: "native-quic".to_owned(),
            fallback_protocols: Vec::new(),
            rtt_millis: Some(1.0),
            bandwidth_bps: Some(1_000_000),
            relay_used: false,
            relay_nodes: Vec::new(),
            path_setup_duration_millis: 1,
            path_switches: 0,
        })
        .journal(TransferJournal {
            digest: SerializableContentId::from(&ContentId::from_bytes(b"journal")),
            format_version: 1,
            entry_count: 8,
            size_bytes: 512,
            is_complete: true,
            created_at_micros: 1_000,
            finalized_at_micros: Some(2_000),
        })
        .add_verification_evidence(checked(VerificationStage::ChunkHash))
        .add_verification_evidence(checked(VerificationStage::Manifest))
        .build()
        .expect("a proof bundle")
}

fn write_bundle(place: &Place, bundle: &AtpProofBundle) {
    let bundle = bundle.to_json_bytes().expect("encode the bundle");
    place.write("bundle.json", bundle);
}

/// The broken bundle counts eight received chunks and names seven.
fn miscounted_bundle(place: &Place) {
    let mut bundle = bundle(8);
    if place.broken {
        bundle.chunk_bitmap.bitmap_data[0] ^= 1;
    }
    write_bundle(place, &bundle);
}

/// The pointer of the broken bundle ends before it begins.
fn bundle_with_a_pointer(place: &Place) {
    let mut bundle = bundle(8);
    let [start, end] = if place.broken { [9, 3] } else { [3, 9] };
    let checksum = SerializableContentId::from(&ContentId::from_bytes(b"events"));
    let pointer = AtpReplayPointer::new("events", start, end, checksum);
    bundle.replay_pointers.insert("all".to_owned(), pointer);
    write_bundle(place, &bundle);
}

/// What a failed run of the lab leaves behind. In the broken folder one byte of the journal is
/// another one than its digest says.
fn crash_pack(place: &Place) {
    let mut trace = TraceBuffer::new(2);
    let text = "ATP violation: manifest_integrity";
    trace.push(TraceEvent::user_trace(1, Time::from_nanos(1), text));
    let violation = TransferViolation {
        violation_type: "manifest_integrity".to_owned(),
        description: "the manifest was changed".to_owned(),
        severity: ViolationSeverity::High,
        evidence: BTreeMap::new(),
    };
    let result = TransferOracleResult {
        oracle_name: "manifest_integrity".to_owned(),
        violations: vec![violation],
        stats: OracleStats {
            entities_tracked: 1,
            events_recorded: 1,
        },
        passed: false,
    };
    let pack = CrashpackBuilder::new()
        .with_oracle_result(result)
        .with_trace(trace)
        .with_seed("lab-seed", 42)
        .build()
        .expect("a crash pack");
    pack.emit_atp_trace(place.path("pack"))
        .expect("write the crash pack");
    if place.broken {
        let mut journal = std::fs::read(place.path("pack/journal")).expect("the journal");
        journal[0] ^= 1;
        place.write("pack/journal", journal);
    }
}

/// Alice knows Bob, who has a laptop. In the broken directory she trusts him no longer.
fn directory(place: &Place) {
    let bob = PeerId::from_label("bob");
    let laptop = DeviceRecord::new(bob, "laptop-1", "laptop").expect("a device");
    let mut peer = PeerRecord::new(bob, "bob").expect("a peer");
    peer.devices.insert(laptop.device_id.clone(), laptop);
    peer.revoked = place.broken;
    let mut directory = PeerDirectory::new();
    directory.upsert_peer(peer, None);
    // The default name of the command, in its working directory.
    let path = place.path("atp-peer-directory.json");
    directory.save_json(path).expect("write the directory");
}

/// A command that finds Bob only as long as he is trusted.
const fn about_bob(command: &'static str, words: &'static str) -> Row {
    row(
        command,
        "the peer is revoked",
        Ask::Files(directory, words),
        [0, 1],
        "!/type",
        ["-", "atp_directory_error"],
    )
}

/// The healthy target lacks a file. The broken one has other text in it.
fn two_trees(place: &Place) {
    place.write("source/notes.txt", "from the source");
    place.write("target/kept.txt", "only here");
    if place.broken {
        place.write("target/notes.txt", "from somebody else");
    }
}

pub const FILES: &[Row] = &[
    // What this build knows about its platform.
    fixed("atp doctor", "--platform", "schema_version"),
    row(
        "atp status",
        "a tenth of the packets is lost",
        Ask::Files(
            |place| {
                let mut telemetry =
                    json!({"trace_id": "t", "workload_id": "w", "sample_count": 16});
                if place.broken {
                    telemetry["loss_permille"] = json!(100);
                }
                place.write("telemetry.json", telemetry.to_string());
            },
            "--telemetry telemetry.json",
        ),
        [0, 0],
        "/decision/fail_closed",
        ["false", "true"],
    ),
    row(
        "atp directory list",
        "the peer is revoked",
        Ask::Files(directory, ""),
        [0, 0],
        "/peers/0/display_name",
        ["bob", "-"],
    ),
    about_bob("atp directory inspect", "bob"),
    about_bob("atp directory rename-peer", "bob robert"),
    about_bob("atp directory rename-device", "bob laptop-1 desktop"),
    about_bob("atp directory revoke", "bob"),
    row(
        "atp early-usability",
        "the report lacks its state",
        Ask::Files(
            |place| {
                let mut report = json!({
                    "stream_id": "stream-1",
                    "usable_state": "VerifiedPrefixAvailable",
                    "final_commit_state": "Pending",
                    "consumption_policy": "VerifiedOnly",
                    "verified_prefix_ranges": [],
                    "policy_exposed_prefix": null,
                    "verified_prefix_end": 4096,
                    "policy_prefix_end": 4096,
                    "total_bytes": 8192,
                    "bytes_sent": 4096,
                    "safety_caveats": [],
                });
                if place.broken {
                    let report = report.as_object_mut().expect("a report");
                    report.remove("usable_state");
                }
                place.write("report.json", report.to_string());
            },
            "--report report.json",
        ),
        [0, 1],
        "!/type",
        ["-", "atp_early_usability_report_parse_error"],
    ),
    row(
        "atp verify",
        "the bundle counts a chunk that it does not name",
        Ask::Files(miscounted_bundle, "bundle.json"),
        [0, 1],
        "!/type",
        ["-", "verification_failed"],
    ),
    // A file has no commit record, so --strict refuses both. The answer says what else is wrong.
    row(
        "atp verify",
        "the bundle counts a chunk that it does not name, and every stage is demanded",
        Ask::Files(miscounted_bundle, "bundle.json --strict"),
        [1, 1],
        "!/context/failed_checks",
        [
            r#"["manifest_commit"]"#,
            r#"["manifest_commit","chunk_coverage"]"#,
        ],
    ),
    row(
        "atp verify",
        "a replay pointer ends before it begins",
        Ask::Files(bundle_with_a_pointer, "bundle.json --strict-replay"),
        [0, 1],
        "!/context/failed_checks",
        ["-", r#"["replay_capability"]"#],
    ),
    row(
        "atp proof",
        "a chunk did not arrive",
        Ask::Files(
            |place| write_bundle(place, &bundle(if place.broken { 7 } else { 8 })),
            "bundle.json --summary",
        ),
        [0, 0],
        "/chunk_completion",
        ["1.0", "0.875"],
    ),
    row(
        "atp replay",
        "one byte of the journal is another one",
        Ask::Files(
            crash_pack,
            "--trace-file pack/transfer.atp-trace --manifest pack/manifest \
             --journal-digest pack/journal.digest --evidence-ledger pack/evidence-ledger.json \
             --pathlog pack/pathlog --quiclog pack/quiclog --repairlog pack/repairlog",
        ),
        [0, 1],
        "!/type",
        ["-", "atp_replay_failed"],
    ),
    row(
        "atp trace analyze",
        "a read failed",
        Ask::Files(
            |place| {
                let mut events = events();
                if place.broken {
                    events.push(ReplayEvent::IoError { token: 1, kind: 0 });
                }
                trace(place, "run.trace", &events);
            },
            "run.trace",
        ),
        [0, 0],
        "/event_summary/error_events",
        ["0", "1"],
    ),
    row(
        "atp trace analyze",
        "a region was opened",
        Ask::Files(
            |place| {
                let mut events = events();
                if place.broken {
                    events.push(ReplayEvent::RegionCreated {
                        region: CompactRegionId(3),
                        parent: None,
                        at_tick: 4,
                    });
                }
                trace(place, "run.trace", &events);
            },
            "run.trace",
        ),
        [0, 0],
        "/event_summary/path_events",
        ["0", "1"],
    ),
    row(
        "atp trace extract",
        "an event is missing",
        Ask::Files(shorter_trace, "run.trace --format json"),
        [0, 0],
        "/2/index",
        ["2", "-"],
    ),
    row(
        "atp trace compare",
        "the second trace has another event",
        Ask::Files(two_traces, "a.trace b.trace"),
        [0, 0],
        "/diverged",
        ["false", "true"],
    ),
    row(
        "atp trace timeline",
        "an event is missing",
        Ask::Files(shorter_trace, "run.trace --format json"),
        [0, 0],
        "/timeline/events_in_window",
        ["3", "2"],
    ),
    row(
        "atp keygen",
        "the file is there already",
        Ask::Files(
            |place| {
                if place.broken {
                    place.secret("key", "an older secret");
                }
            },
            "--secret-file key",
        ),
        [0, 1],
        "!/type",
        ["-", "atp_destination_exists"],
    ),
    row(
        "atp sync",
        "another file has the same name",
        Ask::Files(two_trees, "source target"),
        [0, 0],
        "/converged",
        ["true", "false"],
    ),
    row(
        "atp mirror",
        "the target has a file of its own",
        Ask::Files(
            |place| {
                place.write("source/notes.txt", "from the source");
                place.write("target/notes.txt", "from the source");
                if place.broken {
                    place.write("target/kept.txt", "only here");
                }
            },
            "source target",
        ),
        [0, 1],
        "!/type",
        ["-", "atp_destructive_authorization_required"],
    ),
    row(
        "atp watch",
        "another file has the same name",
        Ask::Files(two_trees, "source target --max-cycles 1"),
        [0, 0],
        "@cycle/converged",
        ["true", "false"],
    ),
];

/// A folder that only its owner may enter, as these commands demand.
fn private(place: &Place, name: &str) {
    std::fs::create_dir_all(place.path(name)).expect("create a folder");
    place.mode(name, 0o700);
}

/// Both sides have the file. In the broken pair each has its own text.
fn two_sides(place: &Place) -> String {
    for name in ["left", "right", "state"] {
        private(place, name);
    }
    place.write("left/notes.txt", "the same");
    let other = if place.broken { "another" } else { "the same" };
    place.write("right/notes.txt", other);
    let [left, right] = [place.arg("left"), place.arg("right")];
    format!(
        "{left} {right} --state-dir {} --initialize",
        place.arg("state")
    )
}

fn local_sync(place: &Place) -> Answer {
    place.ask(&two_sides(place))
}

fn local_watch(place: &Place) -> Answer {
    let words = two_sides(place);
    let quick = "--max-reviews 1 --poll-interval-ms 10 --settle-observations 1";
    place.ask(&format!("{words} {quick}"))
}

/// The two folders of a mirror. The destination has a file of its own if `extra` says so.
fn mirrored(place: &Place, extra: bool) -> String {
    for name in ["left", "right", "staging"] {
        private(place, name);
    }
    place.write("left/notes.txt", "from the source");
    if extra {
        place.write("right/kept.txt", "only here");
    }
    format!("{} {}", place.arg("left"), place.arg("right"))
}

fn local_mirror(place: &Place) -> Answer {
    place.ask(&mirrored(place, place.broken))
}

/// Takes a mirror back that removed a file. In the broken place one byte of the retained file is
/// another one.
fn local_recover(place: &Place) -> Answer {
    let sides = mirrored(place, true);
    let review = place.first("local-mirror", &sides).field("/review_id");
    let staging = place.arg("staging");
    let grants = "--allow-overwrite --allow-permission-change --allow-delete";
    let words = format!("{sides} --apply {review} --staging-dir {staging} {grants}");
    let done = place.first("local-mirror", &words);
    place.write("receipt.json", &done.stdout);
    if place.broken {
        let receipt: serde_json::Value = serde_json::from_str(&done.stdout).expect("a receipt");
        let actions = receipt["result"]["actions"]
            .as_array()
            .expect("the actions");
        let removed = actions.iter().find(|action| action["path"] == "kept.txt");
        let retained = removed.and_then(|action| action["quarantine_path"].as_str());
        std::fs::write(retained.expect("the retained file"), "Only here").expect("alter it");
    }
    place.ask(&format!("{} {sides}", place.arg("receipt.json")))
}

/// The four commands on local folders, which `atp` has as well as `asupersync atp`.
pub const fn local(commands: [&'static str; 4]) -> [Row; 4] {
    let [sync, mirror, recover, watch] = commands;
    [
        row(
            sync,
            "both sides have changed the file",
            Ask::Steps(local_sync),
            [0, 0],
            "/has_conflicts",
            ["false", "true"],
        ),
        row(
            mirror,
            "the destination has a file of its own",
            Ask::Steps(local_mirror),
            [0, 0],
            "/has_destructive_actions",
            ["false", "true"],
        ),
        // A review: it tells the digest of what is there now. The receipt holds none to compare it
        // with, and docs/atp_cli_architecture.md says so.
        row(
            recover,
            "one byte of the retained file is another one",
            Ask::Steps(local_recover),
            [0, 0],
            "/entries/0/quarantined/content_id",
            [
                "sha256:6ddc48e4f033d36ed329c3d4a95c5f0fc0b9efb234ef35e20307215631351c02",
                "sha256:53d196c2405d930becd1b86397192b9ad945bfcb314b2897744f01ae91032c52",
            ],
        ),
        // The second event, behind the one that tells of the start.
        row(
            watch,
            "both sides have changed the file",
            Ask::Steps(local_watch),
            [0, 0],
            "/1/has_conflicts",
            ["false", "true"],
        ),
    ]
}

pub const LOCAL: &[Row] = &local([
    "atp local-sync",
    "atp local-mirror",
    "atp local-recover",
    "atp local-watch",
]);
