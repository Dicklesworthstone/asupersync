//! `scripts/swarm_live_snapshot.py` reads today's state for the five swarm guardrails and changes
//! nothing (asupersync-bi2462.242).
//!
//! `br`, `bv`, `am` and `rch` are recorders here, because the build workers do not have them. The
//! recorders give the answers that the programs gave on 2026-12-25, cut to the fields that the
//! reader takes, and they write down every call. Git is real. The journey over a real repository
//! without recorders is E2E-CLI-08 in `tests/cli_journeys_e2e.rs`.

#![cfg(unix)]

use chrono::{SecondsFormat, TimeDelta, Utc};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

const BEAD: &str = "demo-lane.1";
const AGENT: &str = "GreenLake";
const JOB: &str = "rchw-00000000-0000-4000-8000-000000000001";
/// Kind of the snapshot and the guardrail that judges it.
const GUARDRAILS: [(&str, &str); 5] = [
    ("reaper", "stale_in_progress_bead_reaper"),
    ("graph-drift", "tracker_graph_drift_report"),
    ("lease", "reservation_lease_watchdog"),
    ("closeout", "swarm_lane_closeout_receipt"),
    ("quiet-phase", "rch_quiet_phase_receipt"),
];

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(format!("{name}.py"))
}

fn ago(minutes: i64) -> String {
    (Utc::now() - TimeDelta::minutes(minutes)).to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn program_on_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").expect("PATH"))
        .map(|folder| folder.join(name))
        .find(|file| file.is_file())
        .unwrap_or_else(|| panic!("{name} is installed"))
}

/// A repository with one lane that is ready to be closed, and the recorders.
struct Lane {
    folder: tempfile::TempDir,
    start: String,
}

impl Lane {
    fn new() -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        for name in ["repo/.beads", "bin", "answers"] {
            fs::create_dir_all(folder.path().join(name)).expect("a folder");
        }
        let mut lane = Self {
            folder,
            start: String::new(),
        };
        lane.git(&["init", "--quiet", "--initial-branch=main"]);
        lane.git(&["config", "user.name", "Test"]);
        lane.git(&["config", "user.email", "test@example.invalid"]);
        lane.write("repo/lane.rs", "// before\n");
        lane.tracker("in_progress", "");
        lane.git(&["add", "."]);
        lane.git(&["commit", "--quiet", "--message=start"]);
        lane.start = lane.git(&["rev-parse", "HEAD"]);
        lane.write("repo/lane.rs", "// after\n");
        lane.tracker("closed", "done");
        lane.git(&[
            "commit",
            "--quiet",
            "--all",
            "--message=demo-lane.1: the change",
        ]);
        let origin = lane.path("origin.git").display().to_string();
        lane.git(&["init", "--quiet", "--bare", &origin]);
        lane.git(&["remote", "add", "origin", &origin]);
        lane.git(&["push", "--quiet", "origin", "main", "main:master"]);

        // The words of a call that name its answer.
        for (name, words) in [
            ("br", "$3"),
            ("bv", "$1"),
            ("am", "$1-$2"),
            ("rch", "$1-$2"),
        ] {
            let answer = lane.shown("answers");
            lane.recorder(name, &format!("exec /bin/cat \"{answer}/{name}-{words}\""));
        }
        let git = program_on_path("git");
        lane.recorder("git", &format!("exec '{}' \"$@\"", git.display()));
        lane.answers();
        lane
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn shown(&self, name: &str) -> String {
        self.path(name).display().to_string()
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.path(name), content).expect(name);
    }

    fn git(&self, arguments: &[&str]) -> String {
        let done = Command::new(program_on_path("git"))
            .arg("-C")
            .arg(self.path("repo"))
            .args(arguments)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .expect("git starts");
        assert!(
            done.status.success(),
            "git {arguments:?}: {}",
            text(&done.stderr)
        );
        text(&done.stdout).trim().to_owned()
    }

    fn recorder(&self, name: &str, then: &str) {
        let file = self.path("bin").join(name);
        let calls = self.shown("calls");
        fs::write(
            &file,
            format!("#!/bin/sh\nprintf '%s\\n' \"{name} $*\" >>'{calls}'\n{then}\n"),
        )
        .expect("a recorder");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("executable");
    }

    fn tracker(&self, status: &str, reason: &str) {
        let row = json!({
            "id": BEAD, "title": "The lane", "status": status, "assignee": AGENT,
            "issue_type": "task", "close_reason": reason, "created_by": AGENT,
            "created_at": "2026-01-02T03:04:05.123456789Z", "updated_at": ago(1),
        });
        self.write("repo/.beads/issues.jsonl", &format!("{row}\n"));
    }

    fn answer(&self, name: &str, answer: &Value) {
        self.write(&format!("answers/{name}"), &answer.to_string());
    }

    fn answers(&self) {
        let ready = json!([{"id": "demo-a", "title": "A", "issue_type": "task", "labels": []},
                           {"id": "demo-b", "title": "B", "issue_type": "bug", "labels": []}]);
        self.answer("br-ready", &ready);
        self.answer("br-list", &json!({"total": 2, "issues": []}));
        self.answer(
            "bv---robot-next",
            &json!({"id": "demo-b", "data_hash": "one"}),
        );
        let picks = json!({"quick_ref": {"top_picks": [{"id": "demo-b"}]},
                           "recommendations": [{"id": "demo-b"}, {"id": "demo-a"}]});
        self.answer(
            "bv---robot-triage",
            &json!({"data_hash": "one", "triage": picks}),
        );
        self.answer(
            "am-agents-list",
            &json!([{"name": AGENT, "last_active_ts": ago(1)}]),
        );
        self.answer(
            "am-robot-reservations",
            &json!({"all_active": [{
                "agent": AGENT, "path": "lane.rs", "exclusive": true, "reason": BEAD,
                "granted_at": "2h ago", "granted_ts": ago(120), "expires_ts": ago(-120),
            }]}),
        );
        self.answer(
            "am-mail-search",
            &json!([{"id": 7, "subject": "[br-demo-lane.1] Completed", "thread_id": "br-demo-lane.1",
                     "from": AGENT, "created_ts": ago(2)}]),
        );
        self.write("answers/am-acks-pending", "No pending acks.\n");
        self.answer(
            "rch-jobs-show",
            &json!({"data": {"state": "running", "phase": "execute", "worker_id": "w1",
                             "exit_code": null, "heartbeat_unix_ms": 1}}),
        );
        self.log("finished.log", true);
        self.log("running.log", false);
    }

    /// The lines that RCH 2.1.51 prints around a `cargo test`, which itself quotes another log.
    fn log(&self, name: &str, finished: bool) {
        let commit = self.git(&["rev-parse", "HEAD"]);
        let mut lines = vec![
            format!(
                "  {}  INFO rch::hook: Selected worker: w1 at u@h, local_wrapper_id: {JOB}, x: 1",
                ago(60)
            ),
            format!(
                "  {}  INFO rch::hook::transfer_orchestration: Executing command remotely: env 'CARGO_TARGET_DIR=/data/t/lane' cargo test --test lane",
                ago(59)
            ),
            "   Compiling asupersync v0.7.0 (/data/x)".to_owned(),
            "2026-06-06T01:02:03Z [RCH] local quoted by a test".to_owned(),
        ];
        if finished {
            lines.extend([
                "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured".to_owned(),
                format!(
                    "  {}  INFO rch::hook: Remote command finished: exit=0 in 1200ms",
                    ago(40)
                ),
                "[RCH] remote w1 (12.5s)".to_owned(),
                format!("[RCH] clean-overlay receipt: base={commit} overlay-fingerprint=0 tree=0"),
            ]);
        }
        self.write(name, &(lines.join("\n") + "\n"));
    }

    fn edit_log(&self, edit: impl FnOnce(&str) -> String) {
        let log = fs::read_to_string(self.path("finished.log")).expect("the log");
        self.write("finished.log", &edit(&log));
    }

    fn snapshot(&self, arguments: &[&str]) -> Output {
        self.snapshot_with(&self.path("bin"), arguments)
    }

    fn snapshot_with(&self, programs: &Path, arguments: &[&str]) -> Output {
        Command::new(program_on_path("python3"))
            .arg(script("swarm_live_snapshot"))
            .args(["--command-timeout-seconds", "60"])
            .args(arguments)
            .current_dir(self.path("repo"))
            .env("PATH", programs)
            .stdin(Stdio::null())
            .output()
            .expect("python3 starts")
    }

    fn arguments(&self, kind: &str) -> Vec<String> {
        let lane = "--timeout-seconds 7200 --memory-mb 4096";
        let command = "-- RCH_REQUIRE_REMOTE=1 rch exec -- env CARGO_TARGET_DIR=/t/lane cargo test";
        let words = match kind {
            "lease" => format!(
                "lease --bead {BEAD} --agent {AGENT} --path lane.rs {lane} --remaining-seconds 600 {command}"
            ),
            "closeout" => format!(
                "closeout --bead {BEAD} --agent {AGENT} --path lane.rs --log {} --starting-commit {}",
                self.shown("finished.log"),
                self.start
            ),
            "quiet-phase" => format!(
                "quiet-phase --bead {BEAD} --log {} {lane} {command}",
                self.shown("running.log")
            ),
            kind => kind.to_owned(),
        };
        words.split(' ').map(str::to_owned).collect()
    }

    fn read(&self, kind: &str) -> Value {
        let arguments = self.arguments(kind);
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let done = self.snapshot(&arguments);
        assert!(done.status.success(), "{kind}: {}", text(&done.stderr));
        serde_json::from_slice(&done.stdout).expect(kind)
    }

    /// Every file of the repository, `.git` included, with its content and the time of its change.
    fn files(&self) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
        let mut files = BTreeMap::new();
        let mut folders = vec![self.path("repo"), self.path("origin.git")];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(&folder).expect("a folder") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let changed = path.metadata().and_then(|data| data.modified());
                    let content = fs::read(&path).expect("a file");
                    files.insert(path, (content, changed.expect("a time")));
                }
            }
        }
        files
    }
}

/// A guardrail that takes its snapshot from stdin.
fn guardrail(name: &str, more: &[&str]) -> Child {
    Command::new(program_on_path("python3"))
        .arg(script(name))
        .args(["--live", "-"])
        .args(more)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 starts")
}

/// The guardrail's answer to `input` on its stdin.
fn judge(name: &str, input: &str, more: &[&str]) -> Output {
    let mut child = guardrail(name, more);
    // A guardrail that refuses its options closes the pipe before it reads.
    let _ = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes());
    child.wait_with_output().expect("the guardrail ends")
}

fn verdict(name: &str, snapshot: &Value) -> Value {
    let done = judge(name, &snapshot.to_string(), &[]);
    assert!(done.status.success(), "{name}: {}", text(&done.stderr));
    serde_json::from_slice(&done.stdout).expect(name)
}

#[test]
fn the_commands_are_a_fixed_list_and_only_read() {
    let done = Command::new("python3")
        .arg(script("swarm_live_snapshot"))
        .arg("list-commands")
        .output()
        .expect("python3 starts");
    let commands: BTreeMap<String, Vec<String>> =
        serde_json::from_slice(&done.stdout).expect("the list");
    let lines: Vec<String> = commands.values().map(|words| words.join(" ")).collect();
    // A new line belongs here only after a check that the command changes nothing.
    assert_eq!(
        lines,
        [
            "am acks pending <project> <agent> --limit 1000",
            "am agents list --project <project> --json",
            "am mail search --project <project> --json --limit 10000 <prefix>",
            "am robot reservations --project <project> --all --json",
            "br --no-auto-import --no-auto-flush list --status=open --json",
            "br --no-auto-import --no-auto-flush ready --json",
            "bv --robot-next",
            "bv --robot-triage",
            "git rev-parse --verify <commit>^{commit}",
            "git rev-list --left-right --count HEAD...<commit>",
            "git rev-parse --verify HEAD",
            "git --no-optional-locks log --format=%x1e%H%x1f%cI%x1f%B",
            "git ls-remote origin refs/heads/main refs/heads/master",
            "git --no-optional-locks status --porcelain=v1 -z --no-renames --untracked-files=all",
            "git show <commit>:.beads/issues.jsonl",
            "rch jobs show --json <job>",
        ]
    );
    let source = fs::read_to_string(script("swarm_live_snapshot")).expect("the script");
    assert_eq!(source.matches("subprocess.run(").count(), 1);
    for other_way in [
        "Popen",
        "os.system",
        "os.exec",
        "os.spawn",
        "shell=",
        "socket",
        "urllib",
        "http.client",
        "open(",
        "write_text",
        "write_bytes",
        "unlink",
        ".rename(",
        "os.replace",
        "os.remove",
        "mkdir",
    ] {
        assert!(!source.contains(other_way), "the script has {other_way}");
    }
}

#[test]
fn a_reading_runs_only_the_list_and_changes_nothing() {
    let lane = Lane::new();
    let before = lane.files();
    for (kind, _) in GUARDRAILS {
        lane.read(kind);
    }
    assert!(lane.files() == before, "a file of the repository changed");

    let list = lane.snapshot(&["list-commands"]);
    let commands: BTreeMap<String, Vec<String>> =
        serde_json::from_slice(&list.stdout).expect("the list");
    let values = [
        (
            "<project>",
            lane.path("repo")
                .canonicalize()
                .expect("a path")
                .display()
                .to_string(),
        ),
        ("<prefix>", "demo".to_owned()),
        ("<agent>", AGENT.to_owned()),
        ("<job>", JOB.to_owned()),
    ];
    let head = lane.git(&["rev-parse", "HEAD"]);
    let mut allowed = Vec::new();
    for command in commands.values() {
        let mut call = command.join(" ");
        for (name, value) in &values {
            call = call.replace(name, value);
        }
        for commit in [&lane.start, &head] {
            allowed.push(call.replace("<commit>", commit));
        }
    }
    let calls = fs::read_to_string(lane.path("calls")).expect("the calls");
    for call in calls.lines() {
        assert!(
            allowed.iter().any(|known| known == call),
            "not in the list: {call}"
        );
    }
    for program in ["am", "br", "bv", "git", "rch"] {
        let start = format!("{program} ");
        assert!(
            calls.lines().any(|call| call.starts_with(&start)),
            "{program} ran"
        );
    }
}

#[test]
fn each_guardrail_judges_the_live_state_and_names_its_sources() {
    let lane = Lane::new();
    let reports: BTreeMap<&str, Value> = GUARDRAILS
        .iter()
        .map(|(kind, name)| (*kind, verdict(name, &lane.read(kind))))
        .collect();
    for (kind, report) in &reports {
        assert_eq!(report["data_source"], "live", "{kind}");
        assert!(
            report["source"]
                .as_str()
                .is_some_and(|text| text.starts_with("live (2"))
        );
        for source in report["sources"].as_array().expect("sources") {
            let complete = source["name"].is_string()
                && source["from"].is_string()
                && source["rows"].is_u64()
                && source["age_seconds"].is_i64();
            assert!(complete, "{kind}: {source}");
        }
    }
    let row = |kind: &str| &reports[kind]["rows"][0];
    assert_eq!(
        reports["reaper"]["summary"]["issue_count"], 0,
        "the only bead is closed"
    );
    // Both beads are in `br ready` and in the picks: the first pick of bv wins.
    assert_eq!(
        row("graph-drift")["classification"],
        "consistent-actionable"
    );
    assert_eq!(row("graph-drift")["claim_issue_id"], "demo-b");
    assert_eq!(row("lease")["classification"], "sufficient-ttl");

    let closeout = row("closeout");
    assert_eq!(
        closeout["classification"], "admissible-closeout",
        "{closeout:#}"
    );
    let proof = &closeout["proof_summary"]["commands"][0];
    assert_eq!(
        (
            &proof["worker_identity"],
            &proof["exit_code"],
            &proof["tests_run"]
        ),
        (&json!("w1"), &json!(0), &json!(3))
    );
    assert_eq!(closeout["bead"]["pre_status"], "in_progress");

    // The last line of the log is 59 minutes old, and nothing in it says so.
    let quiet = row("quiet-phase");
    assert_eq!(quiet["classification"], "envelope-timeout-risk");
    let longest = &quiet["quiet_phase_summary"]["longest"];
    assert_eq!(longest["to"], "observed-now");
    // The script gives the moment of its look in whole seconds, which takes up to one off the silence.
    assert!(
        longest["seconds"]
            .as_i64()
            .is_some_and(|seconds| seconds >= 59 * 60 - 1)
    );
    assert_eq!(quiet["rch_job"]["state"], "running");
}

/// The runbook's pipe starts the reader and the guardrail at once, so the guardrail waits for as
/// long as the reading takes. It then judges the moment of the arrival and not its own start.
#[test]
fn a_snapshot_is_judged_at_the_moment_of_its_arrival() {
    let lane = Lane::new();
    let waiting = GUARDRAILS.map(|(kind, name)| {
        let snapshot = lane.read(kind);
        let mut child = guardrail(name, &[]);
        let mut pipe = child.stdin.take().expect("stdin");
        // White space before the JSON text, far more than a pipe holds: once it is written, the
        // guardrail has started to read.
        pipe.write_all(&vec![b' '; 1 << 20])
            .expect("the guardrail reads");
        (kind, snapshot, child, pipe)
    });
    std::thread::sleep(std::time::Duration::from_secs(2));
    for (kind, mut snapshot, child, mut pipe) in waiting {
        snapshot["generated_at"] = json!(ago(0));
        for source in snapshot["sources"].as_array_mut().expect("sources") {
            source["dated"] = json!(ago(0));
        }
        pipe.write_all(snapshot.to_string().as_bytes()).expect(kind);
        drop(pipe);
        let done = child.wait_with_output().expect("the guardrail ends");
        assert!(done.status.success(), "{kind}: {}", text(&done.stderr));
        let report: Value = serde_json::from_slice(&done.stdout).expect(kind);
        let ages: Vec<&Value> = report["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .map(|source| &source["age_seconds"])
            .collect();
        assert!(!ages.is_empty(), "{kind} names its sources");
        assert!(ages.iter().all(|age| age.is_u64()), "{kind}: {ages:?}");
    }
}

/// What the closeout receipt says about a lane that would be ready but for `change`.
fn closeout_after(change: impl FnOnce(&Lane)) -> Value {
    let lane = Lane::new();
    change(&lane);
    let report = verdict("swarm_lane_closeout_receipt", &lane.read("closeout"));
    report["rows"][0]["classification"].clone()
}

#[test]
fn a_forgotten_file_stops_the_closeout() {
    let verdict = closeout_after(|lane| lane.write("repo/forgotten.rs", ""));
    assert_eq!(verdict, "dirty-tree-unclassified");
}

#[test]
fn a_message_that_waits_for_an_answer_stops_the_closeout() {
    let waiting = "55  BlueLake  [br-demo-lane.1] Please look\n";
    let verdict = closeout_after(|lane| lane.write("answers/am-acks-pending", waiting));
    assert_eq!(verdict, "agent-mail-closeout-gap");
}

#[test]
fn a_commit_that_is_not_pushed_stops_the_closeout() {
    let verdict = closeout_after(|lane| {
        lane.git(&["commit", "--quiet", "--allow-empty", "--message=not pushed"]);
    });
    assert_eq!(verdict, "unverified-pushed-refs");
}

#[test]
fn a_reservation_that_is_gone_stops_the_closeout() {
    let none = json!({"all_active": []});
    let verdict = closeout_after(|lane| lane.answer("am-robot-reservations", &none));
    assert_eq!(verdict, "expired-reservation-gap");
}

#[test]
fn a_run_without_a_test_stops_the_closeout() {
    let verdict = closeout_after(|lane| lane.edit_log(|log| log.replace("3 passed", "0 passed")));
    assert_eq!(verdict, "zero-test-exact-filter");
}

#[test]
fn a_red_run_stops_the_closeout() {
    // Its log has neither the line with the worker nor a receipt.
    let verdict = closeout_after(|lane| {
        lane.edit_log(|log| {
            let lines = log.lines().filter(|line| !line.starts_with("[RCH]"));
            let red: Vec<&str> = lines.collect();
            red.join("\n").replace("exit=0", "exit=101")
        });
    });
    assert_eq!(verdict, "failed-proof-cited-green");
}

#[test]
fn what_cannot_be_read_is_no_answer() {
    let lane = Lane::new();
    let refused = |done: &Output, reason: &str| {
        let stderr = text(&done.stderr);
        assert!(
            !done.status.success() && done.stdout.is_empty(),
            "accepted: {reason}"
        );
        assert!(stderr.contains(reason), "{reason:?} is not in {stderr:?}");
    };
    let empty = lane.path("answers");
    refused(
        &lane.snapshot_with(&empty, &["reaper"]),
        "is not installed here",
    );
    lane.recorder("am", "echo 'the server is down' >&2; exit 3");
    refused(&lane.snapshot(&["reaper"]), "ended 3: the server is down");
    lane.recorder("am", "exec /bin/sleep 600");
    refused(
        &lane.snapshot(&["--command-timeout-seconds", "1", "reaper"]),
        "gave no answer within 1 s; --command-timeout-seconds allows more",
    );
    refused(
        &lane.snapshot(&[
            "closeout",
            "--bead",
            "demo-none",
            "--agent",
            AGENT,
            "--path",
            "a",
            "--log",
            "a",
            "--starting-commit",
            &lane.start,
        ]),
        "demo-none is not in",
    );

    // An export of Agent Mail counts for an hour.
    let mut export = json!({
        "schema_version": "swarm-agent-mail-export-v1", "generated_at": ago(59),
        "agents": [], "reservations": [], "messages": [],
    });
    let file = lane.shown("mail.json");
    lane.write("mail.json", &export.to_string());
    let read = lane.snapshot(&["--agent-mail", &file, "reaper"]);
    assert!(read.status.success(), "{}", text(&read.stderr));
    export["generated_at"] = json!(ago(61));
    lane.write("mail.json", &export.to_string());
    refused(
        &lane.snapshot(&["--agent-mail", &file, "reaper"]),
        "older than one hour",
    );

    let mut snapshot: Value = serde_json::from_slice(&read.stdout).expect("a snapshot");
    for (kind, name) in GUARDRAILS {
        refused(&judge(name, "", &[]), "no snapshot");
        refused(&judge(name, "{}", &[]), "snapshot");
        refused(
            &judge(name, "", &["--generated-at", "2026-06-06T00:00:00Z"]),
            "--fixture",
        );
        if kind != "reaper" {
            refused(
                &judge(name, &snapshot.to_string(), &[]),
                "not a `swarm_live_snapshot.py",
            );
        }
    }
    let reaper = GUARDRAILS[0].1;
    refused(
        &judge(reaper, &snapshot.to_string(), &["--mode", "apply"]),
        "for fixtures",
    );
    snapshot["generated_at"] = json!(ago(61));
    refused(
        &judge(reaper, &snapshot.to_string(), &[]),
        "older than one hour",
    );
}
