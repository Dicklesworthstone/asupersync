#!/usr/bin/env python3
"""Read today's state for the five swarm guardrails and print one dated snapshot.

The guardrails evaluate what they are given and read nothing themselves. This
script reads for them: the tracker export, Git, `br`, `bv`, Agent Mail, RCH and
the logs of a lane. It starts only the programs in COMMANDS, each of which only
reads, and prints JSON to stdout. It writes no file and changes no bead,
reservation, message or Git ref; `br` and `bv` keep their own locks and caches.

    python3 scripts/swarm_live_snapshot.py reaper |
        python3 scripts/stale_in_progress_bead_reaper.py --live - --output markdown

docs/third_wave_swarm_operator_runbook.md has the command for each guardrail.
"""

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, NoReturn


SCHEMA_VERSION = "swarm-live-snapshot-v1"
AGENT_MAIL_SCHEMA_VERSION = "swarm-agent-mail-export-v1"
MAX_EXPORT_AGE_SECONDS = 3600
TRACKER = ".beads/issues.jsonl"

# Everything that this script can start. `<name>` is filled in from checked
# values; nothing goes through a shell.
COMMANDS: dict[str, list[str]] = {
    "git-log": ["git", "--no-optional-locks", "log", "--format=%x1e%H%x1f%cI%x1f%B"],
    "git-status": [
        "git",
        "--no-optional-locks",
        "status",
        "--porcelain=v1",
        "-z",
        "--no-renames",
        "--untracked-files=all",
    ],
    "git-head": ["git", "rev-parse", "--verify", "HEAD"],
    "git-commit": ["git", "rev-parse", "--verify", "<commit>^{commit}"],
    "git-tracker-at": ["git", "show", f"<commit>:{TRACKER}"],
    "git-distance": ["git", "rev-list", "--left-right", "--count", "HEAD...<commit>"],
    "git-remote-refs": ["git", "ls-remote", "origin", "refs/heads/main", "refs/heads/master"],
    "br-ready": ["br", "--no-auto-import", "--no-auto-flush", "ready", "--json"],
    "br-list": ["br", "--no-auto-import", "--no-auto-flush", "list", "--status=open", "--json"],
    "bv-robot-next": ["bv", "--robot-next"],
    "bv-robot-triage": ["bv", "--robot-triage"],
    "am-agents": ["am", "agents", "list", "--project", "<project>", "--json"],
    "am-reservations": ["am", "robot", "reservations", "--project", "<project>", "--all", "--json"],
    "am-messages": [
        "am",
        "mail",
        "search",
        "--project",
        "<project>",
        "--json",
        "--limit",
        "10000",
        "<prefix>",
    ],
    "am-acks": ["am", "acks", "pending", "<project>", "<agent>", "--limit", "1000"],
    "rch-job": ["rch", "jobs", "show", "--json", "<job>"],
}

VALUE_PATTERNS = {
    "commit": r"[0-9a-f]{7,64}",
    "project": r"/.+",
    "prefix": r"[A-Za-z0-9_]+",
    "agent": r"[A-Za-z0-9][A-Za-z0-9_-]*",
    "job": r"rchw-[0-9a-f-]{36}",
}

TIMESTAMP_RE = re.compile(
    r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?"
)
WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
ASSIGNMENT_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", re.DOTALL)
# A log holds the output of the tests too, which may quote other logs. These lines are RCH's own.
RCH_LINE_RE = re.compile(r"\s*(?:\[RCH\]|\d{4}-\d\d-\d\dT\S+\s+\w+\s+rch(?:::|:|\s))")
PROGRESS_LINE_RE = re.compile(
    r"\s*(?:Compiling|Checking|Finished) asupersync"
    r"|.*(?i:falling back to local|executing locally|local fallback)"
)
JOB_RE = re.compile(r"local_wrapper_id: (rchw-[0-9a-f-]{36})")
WORKER_RE = re.compile(r"^\[RCH\] remote (\S+) \([0-9.]+s\)", re.MULTILINE)
RECEIPT_RE = re.compile(r"^\[RCH\] clean-overlay receipt: base=([0-9a-f]{40})", re.MULTILINE)
REMOTE_COMMAND_RE = re.compile(r"Executing command remotely: (.+)$", re.MULTILINE)
REMOTE_EXIT_RE = re.compile(r"Remote command finished: exit=(-?\d+)")
# RCH forgets a job some time after its end; the log then has to speak for itself.
JOB_UNKNOWN = "RCH-E332"
TEST_RESULT_RE = re.compile(r"test result: \w+\. (\d+) passed; (\d+) failed;")


def refuse(message: str) -> NoReturn:
    raise SystemExit(f"swarm_live_snapshot: {message}")


def moment(value: Any) -> dt.datetime | None:
    """Tracker, Git, Agent Mail and RCH write fractions and offsets of different lengths."""
    match = TIMESTAMP_RE.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        return None
    day, clock, offset = match.groups()
    offset = "+00:00" if offset in (None, "Z") else offset
    if ":" not in offset:
        offset = f"{offset[:3]}:{offset[3:]}"
    return dt.datetime.fromisoformat(f"{day}T{clock}{offset}").astimezone(dt.timezone.utc)


def stamp(value: dt.datetime | None) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else ""


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def text(value: Any) -> str:
    return value if isinstance(value, str) else ""


class Reading(NamedTuple):
    command: str
    observed_at: str
    exit_code: int
    stdout: str
    stderr: str

    def accepted(self) -> "Reading":
        if self.exit_code != 0:
            said = (self.stderr.strip() or self.stdout.strip())[:600]
            refuse(f"`{self.command}` ended {self.exit_code}: {said}")
        return self


class Reader:
    """Runs the commands of COMMANDS in the repository and keeps a list of what was read."""

    def __init__(self, repo: Path, timeout: float) -> None:
        self.repo = repo
        self.timeout = timeout
        self.sources: list[dict[str, Any]] = []

    def run(self, name: str, **values: str) -> Reading:
        argv = []
        for part in COMMANDS[name]:
            for key, value in values.items():
                if f"<{key}>" not in part:
                    continue
                if not re.fullmatch(VALUE_PATTERNS[key], value):
                    refuse(f"{name}: {value!r} is no {key}")
                part = part.replace(f"<{key}>", value)
            argv.append(part)
        shown = shlex.join(argv)
        observed_at = stamp(now())
        try:
            done = subprocess.run(
                argv,
                cwd=self.repo,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError:
            refuse(f"`{argv[0]}` is not installed here, so `{shown}` cannot be read")
        except subprocess.TimeoutExpired:
            refuse(
                f"`{shown}` gave no answer within {self.timeout:g} s; "
                "--command-timeout-seconds allows more"
            )
        return Reading(
            shown,
            observed_at,
            done.returncode,
            done.stdout.decode("utf-8", "replace"),
            done.stderr.decode("utf-8", "replace"),
        )

    def need(self, name: str, **values: str) -> Reading:
        return self.run(name, **values).accepted()

    def together(self, *names: str, **values: str) -> list[Reading]:
        """Independent readings at the same time: each of them can take a minute on a busy host."""
        with concurrent.futures.ThreadPoolExecutor(len(names)) as pool:
            return [job.result() for job in [pool.submit(self.run, n, **values) for n in names]]

    def note(self, name: str, read_from: str, dated: str, rows: int) -> None:
        self.sources.append({"name": name, "from": read_from, "dated": dated, "rows": rows})

    def note_reading(self, name: str, reading: Reading, rows: int) -> None:
        self.note(name, reading.command, reading.observed_at, rows)

    def note_file(self, name: str, path: Path, rows: int) -> None:
        changed = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc)
        self.note(name, str(path), stamp(changed), rows)


def parsed(reading: Reading) -> Any:
    try:
        return json.loads(reading.stdout)
    except ValueError as err:
        refuse(f"`{reading.command}` printed no JSON: {err}")


def tracker_rows(content: str, name: str) -> list[dict[str, Any]]:
    rows = []
    for number, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as err:
            refuse(f"{name}:{number}: {err}")
        if not isinstance(row, dict) or not text(row.get("id")):
            refuse(f"{name}:{number}: not a bead")
        rows.append(row)
    return rows


def read_tracker(reader: Reader) -> list[dict[str, Any]]:
    path = reader.repo / TRACKER
    try:
        rows = tracker_rows(path.read_text(encoding="utf-8"), TRACKER)
    except OSError as err:
        refuse(f"{path}: {err.strerror}")
    if not rows:
        refuse(f"{path} holds no bead")
    reader.note_file("tracker", path, len(rows))
    return rows


def find_bead(rows: list[dict[str, Any]], bead: str) -> dict[str, Any]:
    for row in rows:
        if row["id"] == bead:
            return row
    refuse(f"{bead} is not in {TRACKER}")


class Names:
    """Finds the beads that a text names: in full, with `br-` in front, or without the prefix."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.ids = {row["id"] for row in rows}
        self.prefix = Counter(bead.partition("-")[0] for bead in self.ids).most_common(1)[0][0]

    def within(self, content: str) -> set[str]:
        found = set()
        for word in WORD_RE.findall(content):
            word = word.rstrip("._-").removeprefix("br-")
            found.update({word, f"{self.prefix}-{word}"} & self.ids)
        return found


def agent_rows(answer: Any) -> list[dict[str, Any]]:
    return [
        {"name": text(row.get("name")), "last_active_at": stamp(moment(row.get("last_active_ts")))}
        for row in answer
    ]


def reservation_rows(answer: Any) -> list[dict[str, Any]]:
    return [
        {
            "id": row.get("id"),
            "agent": text(row.get("agent")),
            "path": text(row.get("path")),
            "exclusive": row.get("exclusive") is True,
            "granted_at": stamp(moment(row.get("granted_ts"))),
            "expires_at": stamp(moment(row.get("expires_ts"))),
            "reason": text(row.get("reason")),
        }
        for row in answer["all_active"]
    ]


def message_rows(answer: Any) -> list[dict[str, Any]]:
    return [
        {
            "id": str(row.get("id", "")),
            "from": text(row.get("from")),
            "created_at": stamp(moment(row.get("created_ts"))),
            "subject": text(row.get("subject")),
            "thread_id": text(row.get("thread_id")),
        }
        for row in answer
    ]


AGENT_MAIL_PARTS = {
    "agents": ("am-agents", agent_rows),
    "reservations": ("am-reservations", reservation_rows),
    "messages": ("am-messages", message_rows),
}


def read_agent_mail(
    reader: Reader, args: argparse.Namespace, prefix: str, parts: Iterable[str], agent: str = ""
) -> dict[str, Any]:
    if args.agent_mail:
        return load_agent_mail(reader, Path(args.agent_mail), agent)
    names = [AGENT_MAIL_PARTS[part][0] for part in parts] + (["am-acks"] if agent else [])
    readings = reader.together(*names, project=args.project, prefix=prefix, agent=agent)
    mail: dict[str, Any] = {
        "schema_version": AGENT_MAIL_SCHEMA_VERSION,
        "generated_at": min(reading.accepted().observed_at for reading in readings),
    }
    for part, reading in zip(parts, readings):
        try:
            mail[part] = AGENT_MAIL_PARTS[part][1](parsed(reading))
        except (AttributeError, KeyError, TypeError) as err:
            refuse(f"`{reading.command}` answered in an unknown form: {err!r}")
        reader.note_reading(AGENT_MAIL_PARTS[part][0], reading, len(mail[part]))
    if agent:
        # A table for people. Every line of it is one message that still waits for an answer.
        lines = [line.strip() for line in readings[-1].stdout.splitlines() if line.strip()]
        mail["pending_acks"] = {agent: [] if lines == ["No pending acks."] else lines}
        reader.note_reading("am-acks", readings[-1], len(mail["pending_acks"][agent]))
    return mail


def load_agent_mail(reader: Reader, path: Path, agent: str) -> dict[str, Any]:
    try:
        mail = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        refuse(f"{path}: {err}")
    if not isinstance(mail, dict) or mail.get("schema_version") != AGENT_MAIL_SCHEMA_VERSION:
        refuse(f"{path}: schema_version must be {AGENT_MAIL_SCHEMA_VERSION}")
    made = moment(mail.get("generated_at"))
    if made is None:
        refuse(f"{path}: generated_at is missing")
    age = (now() - made).total_seconds()
    if not -60 <= age <= MAX_EXPORT_AGE_SECONDS:
        refuse(
            f"{path} was made at {stamp(made)}; an export older than one hour, "
            "or from the future, does not count as today's state"
        )
    for key in AGENT_MAIL_PARTS:
        if not isinstance(mail.get(key), list):
            refuse(f"{path}: {key} is missing")
    if agent and agent not in mail.get("pending_acks", {}):
        refuse(f"{path} was made without `--agent {agent}`, so it lacks the open acknowledgements")
    rows = len(mail["agents"]) + len(mail["reservations"]) + len(mail["messages"])
    reader.note("agent-mail-export", str(path), stamp(made), rows)
    return mail


def newest(entries: Iterable[tuple[str, str]]) -> dict[str, str] | None:
    """The newest of (moment, where it was seen). Stamps of one form sort like their moments."""
    known = [entry for entry in entries if entry[0]]
    if not known:
        return None
    at, seen = max(known)
    return {"at": at, "ref": seen}


def reaper(reader: Reader, args: argparse.Namespace) -> dict[str, Any]:
    rows = read_tracker(reader)
    names = Names(rows)
    mail = read_agent_mail(reader, args, names.prefix, AGENT_MAIL_PARTS)
    today = now()
    current = stamp(today)

    commits: dict[str, tuple[str, str]] = {}
    log = reader.need("git-log")
    entries = [entry.split("\x1f", 2) for entry in log.stdout.split("\x1e")[1:]]
    for commit, committed_at, message in entries:
        for bead in names.within(message):
            seen = (stamp(moment(committed_at)), f"commit {commit[:12]}")
            commits[bead] = max(seen, commits.get(bead, seen))
    reader.note_reading("git-log", log, len(entries))

    messages: dict[str, list[tuple[str, str]]] = {}
    for message in mail["messages"]:
        for bead in names.within(f"{message['subject']} {message['thread_id']}"):
            seen = (message["created_at"], f"message {message['id']} by {message['from']}")
            messages.setdefault(bead, []).append(seen)

    reserved: dict[str, dict[str, Any]] = {}
    for row in mail["reservations"]:
        if row["expires_at"] > current:
            for bead in names.within(row["reason"]):
                reserved.setdefault(bead, row)

    alive: dict[str, list[tuple[str, str]]] = {}
    for row in rows:
        alive.setdefault(text(row.get("created_by")), []).append(
            (stamp(moment(row.get("created_at"))), f"created {row['id']}")
        )
        for comment in row.get("comments") or []:
            alive.setdefault(text(comment.get("author")), []).append(
                (stamp(moment(comment.get("created_at"))), f"comment on {row['id']}")
            )
    for row in mail["agents"]:
        alive.setdefault(row["name"], []).append((row["last_active_at"], "Agent Mail"))
    for row in mail["messages"]:
        alive.setdefault(row["from"], []).append((row["created_at"], f"message {row['id']}"))
    for row in mail["reservations"]:
        alive.setdefault(row["agent"], []).append((row["granted_at"], "reservation"))

    claimed = [row for row in rows if row.get("status") == "in_progress"]
    limit = stamp(today - dt.timedelta(days=args.stale_days))
    owners = []
    for name in sorted({text(row.get("assignee")) for row in claimed} - {""}):
        seen = newest(alive.get(name, []))
        owners.append(
            {
                "name": name,
                "active": seen is not None and seen["at"] > limit,
                "last_active_at": seen["at"] if seen else "",
                "seen_in": seen["ref"] if seen else "",
            }
        )
    issues = []
    for row in claimed:
        comments = [
            (stamp(moment(comment.get("created_at"))), f"comment by {text(comment.get('author'))}")
            for comment in row.get("comments") or []
        ]
        held = reserved.get(row["id"])
        issues.append(
            {
                "id": row["id"],
                "title": text(row.get("title")),
                "status": "in_progress",
                "assignee": text(row.get("assignee")),
                "updated_at": stamp(moment(row.get("updated_at"))),
                "priority": row.get("priority"),
                "issue_type": text(row.get("issue_type")),
                "evidence": {
                    "commit": newest([commits[row["id"]]] if row["id"] in commits else []),
                    "comment": newest(comments),
                    "message": newest(messages.get(row["id"], [])),
                    "reservation": held
                    and {key: held[key] for key in ("agent", "path", "expires_at")},
                },
            }
        )
    return {
        "schema_version": "stale-in-progress-bead-reaper-fixture-v1",
        "inactivity_threshold_seconds": args.stale_days * 86400,
        "active_agent_snapshot_id": f"agent-mail-{mail['generated_at']}",
        "active_agents": owners,
        "issues": issues,
    }


def graph_drift(reader: Reader, _args: argparse.Namespace) -> dict[str, Any]:
    names = ["br-ready", "br-list", "bv-robot-next", "bv-robot-triage"]
    readings = dict(zip(names, reader.together(*names), strict=True))
    content = {
        name: parsed(reading) if reading.exit_code == 0 else {}
        for name, reading in readings.items()
    }
    ready = content["br-ready"] or []
    follow, triage = content["bv-robot-next"], content["bv-robot-triage"]
    picks = triage.get("triage", {}).get("quick_ref", {}).get("top_picks", [])
    advice = triage.get("triage", {}).get("recommendations", [])
    open_beads = content["br-list"].get("total", 0)
    for name, rows in zip(names, [len(ready), open_beads, 1, len(advice)], strict=True):
        reader.note_reading(name, readings[name], rows)
    return {
        "schema_version": "tracker-graph-drift-fixture-v1",
        "max_snapshot_age_seconds": 900,
        "scenarios": [
            {
                "scenario_id": "live-tracker",
                "description": f"Answers of br and bv in {reader.repo}.",
                "command_provenance": {
                    name: {"command": reading.command, "exit_code": reading.exit_code}
                    for name, reading in readings.items()
                },
                "br_ready": {
                    "generated_at": readings["br-ready"].observed_at,
                    "issues": [
                        {key: row.get(key) for key in ("id", "title", "issue_type", "labels")}
                        for row in ready
                    ],
                },
                "br_list": {
                    "generated_at": readings["br-list"].observed_at,
                    "open_count": open_beads,
                },
                "bv_next": {
                    "generated_at": readings["bv-robot-next"].observed_at,
                    "data_hash": text(follow.get("data_hash")),
                    "id": text(follow.get("id")),
                },
                "bv_triage": {
                    "generated_at": readings["bv-robot-triage"].observed_at,
                    "data_hash": text(triage.get("data_hash")),
                    "triage": {
                        "quick_ref": {"top_picks": [{"id": row.get("id")} for row in picks]},
                        "recommendations": [{"id": row.get("id")} for row in advice],
                    },
                },
            }
        ],
    }


def lane_command(words: list[str]) -> tuple[list[str], dict[str, str]]:
    """Splits `NAME=value ... program arg ...`, the form in which a lane is typed."""
    env = {}
    while words and (match := ASSIGNMENT_RE.fullmatch(words[0])):
        env[match[1]] = match[2]
        words = words[1:]
    return words, env


def lane_of(reader: Reader, args: argparse.Namespace) -> dict[str, Any]:
    argv, env = lane_command(args.command)
    if not argv:
        refuse("give the lane's command after `--`, with RCH_REQUIRE_REMOTE=1 in front of it")
    target = next((part for part in argv if part.startswith("CARGO_TARGET_DIR=")), "")
    remote = env.get("RCH_REQUIRE_REMOTE", "").lower() in {"1", "true", "yes", "on"}
    head = reader.need("git-head")
    reader.note_reading("git-head", head, 1)
    return {
        "bead_id": args.bead,
        "command_id": args.command_id or args.bead,
        "proof_envelope": {
            "timeout_seconds": args.timeout_seconds,
            "memory_mb": args.memory_mb,
            "remote_required": remote,
            "no_local_fallback": remote,
        },
        "command_provenance": {
            "argv": argv,
            "env": env,
            "source_fingerprint": f"git:{head.stdout.strip()}",
            "target_dir_class": os.path.basename(target.partition("=")[2].rstrip("/")),
        },
    }


def held_by(mail: dict[str, Any]) -> list[dict[str, Any]]:
    return [{**row, "status": "active"} for row in mail["reservations"]]


def lease(reader: Reader, args: argparse.Namespace) -> dict[str, Any]:
    rows = read_tracker(reader)
    find_bead(rows, args.bead)
    mail = read_agent_mail(reader, args, Names(rows).prefix, ["reservations"])
    return {
        "schema_version": "reservation-lease-watchdog-fixture-v1",
        "self_agent": args.agent,
        "scenarios": [
            {
                "scenario_id": args.bead,
                "description": "Reservations in Agent Mail against the paths of this lane.",
                "self_agent": args.agent,
                "expected_remaining_seconds": args.remaining_seconds,
                "renewal_threshold_seconds": args.margin_seconds,
                "renewal_ttl_seconds": args.remaining_seconds + 2 * args.margin_seconds,
                "reservation_reason": args.bead,
                "expected_paths": args.path,
                "lane": lane_of(reader, args),
                "active_reservations": held_by(mail),
                "renewal_attempt": {"requested": False},
            }
        ],
    }


def read_log(reader: Reader, path: Path) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        refuse(f"{path}: {err.strerror}")
    reader.note_file("lane-log", path, content.count("\n"))
    return content


def proof_of(path: Path, content: str) -> tuple[dict[str, Any], list[str]]:
    """What the log of one RCH run proves, and the moments between which it ran."""
    tests = sum(int(good) + int(bad) for good, bad in TEST_RESULT_RE.findall(content))
    content = "\n".join(line for line in content.splitlines() if RCH_LINE_RE.match(line))
    commands = REMOTE_COMMAND_RE.findall(content)
    try:
        words, env = lane_command(shlex.split(commands[-1]) if commands else [])
    except ValueError as err:
        refuse(f"{path}: the remote command cannot be read: {err}")
    if words[:1] == ["env"]:
        words, env = lane_command(words[1:])
    exits = REMOTE_EXIT_RE.findall(content)
    exit_code = int(exits[-1]) if exits else 1
    workers = WORKER_RE.findall(content)
    receipts = RECEIPT_RE.findall(content)
    # RCH names the source of a run only when the run was green.
    source = f"git:{receipts[-1]}" if receipts else ""
    if exit_code != 0:
        source = "unknown: the run failed"
    moments = [
        stamp(moment(match[0])) for match in map(TIMESTAMP_RE.search, content.splitlines()) if match
    ]
    proof = {
        "command_id": path.name.removesuffix(".log"),
        "argv": words,
        "env": env,
        "rch_remote_required": True,
        "worker_identity": workers[-1] if workers else "",
        "exit_code": exit_code,
        "tests_run": tests,
        # A `cargo test` that ran nothing proves nothing, whatever its filter was.
        "exact_filter": words[:2] == ["cargo", "test"],
        "target_dir_class": os.path.basename(env.get("CARGO_TARGET_DIR", "").rstrip("/")),
        "source_fingerprint": source,
        "cited_as_green": True,
    }
    return proof, moments


def closeout(reader: Reader, args: argparse.Namespace) -> dict[str, Any]:
    rows = read_tracker(reader)
    bead = find_bead(rows, args.bead)
    names = Names(rows)
    mail = read_agent_mail(
        reader, args, names.prefix, ["reservations", "messages"], args.agent
    )
    start = reader.need("git-commit", commit=args.starting_commit).stdout.strip()
    before = [
        row
        for row in tracker_rows(
            reader.need("git-tracker-at", commit=start).stdout, f"{TRACKER} at {start[:12]}"
        )
        if row["id"] == args.bead
    ]
    head = reader.need("git-head").stdout.strip()

    proofs, moments = [], []
    for log in args.log:
        proof, seen = proof_of(Path(log), read_log(reader, Path(log)))
        proofs.append(proof)
        moments += seen

    thread = [
        message
        for message in mail["messages"]
        if args.bead in names.within(f"{message['subject']} {message['thread_id']}")
    ]
    refs = reader.need("git-remote-refs")
    remote = {
        ref: commit for commit, ref in (line.split("\t") for line in refs.stdout.splitlines())
    }
    reader.note_reading("git-remote-refs", refs, len(remote))
    main = remote.get("refs/heads/main", "")
    distance = reader.run("git-distance", commit=main) if main else None
    counted = distance is not None and distance.exit_code == 0
    ahead, behind = map(int, distance.stdout.split()) if counted else (-1, -1)

    status = reader.need("git-status")
    owners = {row["path"]: row["agent"] for row in mail["reservations"]}
    dirty = []
    for entry in filter(None, status.stdout.split("\0")):
        path = entry[3:]
        kind = "unclassified"
        if path in args.path:
            kind = "owned"
        elif path in args.unstaged:
            kind = "intentionally-unstaged"
        elif owners.get(path, args.agent) != args.agent:
            kind = "peer-owned"
        dirty.append({"path": path, "classification": kind, "holder": owners.get(path, "")})
    reader.note_reading("git-status", status, len(dirty))

    return {
        "schema_version": "swarm-lane-closeout-fixture-v1",
        "scenarios": [
            {
                "scenario_id": args.bead,
                "description": "The lane as tracker, Agent Mail, its logs and Git show it now.",
                "owned_paths": args.path,
                "bead": {
                    "id": args.bead,
                    "title": text(bead.get("title")),
                    "pre_status": text(before[0].get("status")) if before else "not in the tracker",
                    "post_status": text(bead.get("status")),
                    "assignee": text(bead.get("assignee")),
                    "close_reason": text(bead.get("close_reason")),
                },
                "agent_mail": {
                    "agent_name": args.agent,
                    "thread_id": max(thread, key=lambda row: row["created_at"])["thread_id"]
                    if thread
                    else "",
                    "messages_sent": [row for row in thread if row["from"] == args.agent],
                    "ack_required_messages": [
                        {"id": line, "acknowledged": False}
                        for line in mail["pending_acks"][args.agent]
                    ],
                },
                "reservations": {
                    "validation_started_at": min(moments, default=""),
                    "validation_finished_at": max(moments, default=""),
                    "held": [row for row in held_by(mail) if row["agent"] == args.agent],
                },
                "proof_commands": proofs,
                "git": {
                    "starting_head": f"git:{start}",
                    "committed_head": f"git:{head}",
                    "origin_main": {
                        "push_success": counted and ahead == 0,
                        "verified": counted,
                        "post_push_ahead_behind": {
                            "ahead": ahead,
                            "behind": behind,
                            "verified": counted,
                        },
                    },
                    "legacy_mirror": {
                        "source_ref": "main",
                        "push_success": bool(main) and remote.get("refs/heads/master") == main,
                        "verified": bool(main) and "refs/heads/master" in remote,
                    },
                },
                "dirty_tree": dirty,
            }
        ],
    }


def quiet_phase(reader: Reader, args: argparse.Namespace) -> dict[str, Any]:
    path = Path(args.log)
    content = read_log(reader, path)
    lane = lane_of(reader, args)
    lane["proof_envelope"]["quiet_warning_seconds"] = args.quiet_warning_seconds
    jobs = JOB_RE.findall(content)
    status = {}
    if jobs:
        reading = reader.run("rch-job", job=jobs[-1])
        answer = parsed(reading)
        if (answer.get("error") or {}).get("code") == JOB_UNKNOWN:
            status = {"state": "not in RCH's local history"}
        else:
            reading.accepted()
            data = answer["data"]
            status = {key: data.get(key) for key in ("state", "phase", "worker_id", "exit_code")}
        reader.note_reading("rch-job", reading, 1)
    return {
        "schema_version": "rch-quiet-phase-fixture-v1",
        "scenarios": [
            {
                "scenario_id": path.name.removesuffix(".log"),
                "description": "The log of this lane and what RCH says about its job.",
                "lane": lane,
                "observed_at": stamp(now()),
                "job_status": status,
                "log_excerpt": "\n".join(
                    line.strip()
                    for line in content.splitlines()
                    if RCH_LINE_RE.match(line) or PROGRESS_LINE_RE.match(line)
                ),
            }
        ],
    }


GUARDRAILS = {
    "reaper": reaper,
    "graph-drift": graph_drift,
    "lease": lease,
    "closeout": closeout,
    "quiet-phase": quiet_phase,
}


def parse_args(argv: list[str]) -> argparse.Namespace:
    # The lane's own command stands behind `--` and may hold options of its own.
    command: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, command = argv[:split], argv[split + 1 :]
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=".", help="the checkout to read (default: this folder)")
    parser.add_argument("--project", help="its Agent Mail project key (default: the full path)")
    parser.add_argument(
        "--agent-mail",
        metavar="FILE",
        help="read Agent Mail from an export made with `agent-mail` within the last hour",
    )
    parser.add_argument(
        "--command-timeout-seconds", type=float, default=300, help="for each program (default 300)"
    )
    kinds = parser.add_subparsers(dest="kind", required=True)
    kinds.add_parser("list-commands", help="print every program call that this script can make")
    export = kinds.add_parser("agent-mail", help="print an export for a host without Agent Mail")
    export.add_argument("--agent", default="", help="include the open acknowledgements of this agent")
    stale = kinds.add_parser("reaper", help="for stale_in_progress_bead_reaper.py")
    stale.add_argument("--stale-days", type=int, default=7, help="days without a sign of work")
    kinds.add_parser("graph-drift", help="for tracker_graph_drift_report.py")

    lane = argparse.ArgumentParser(add_help=False)
    lane.add_argument("--bead", required=True)
    owned = argparse.ArgumentParser(add_help=False)
    owned.add_argument("--agent", required=True, help="your Agent Mail name")
    owned.add_argument("--path", action="append", required=True, help="a path of the lane; repeat")
    envelope = argparse.ArgumentParser(add_help=False)
    envelope.add_argument("--command-id", default="")
    envelope.add_argument("--timeout-seconds", type=int, required=True)
    envelope.add_argument("--memory-mb", type=int, required=True)

    leased = kinds.add_parser(
        "lease", parents=[lane, owned, envelope], help="for reservation_lease_watchdog.py"
    )
    leased.add_argument("--remaining-seconds", type=int, required=True)
    leased.add_argument("--margin-seconds", type=int, default=900)
    closed = kinds.add_parser(
        "closeout", parents=[lane, owned], help="for swarm_lane_closeout_receipt.py"
    )
    closed.add_argument("--log", action="append", required=True, help="log of a cited run; repeat")
    closed.add_argument("--starting-commit", required=True, help="HEAD before the lane began")
    closed.add_argument(
        "--unstaged", action="append", default=[], help="a dirty path that stays on purpose; repeat"
    )
    quiet = kinds.add_parser(
        "quiet-phase", parents=[lane, envelope], help="for rch_quiet_phase_receipt.py"
    )
    quiet.add_argument("--log", required=True, help="what `rch exec` has printed so far")
    quiet.add_argument("--quiet-warning-seconds", type=int, default=600)

    args = parser.parse_args(argv)
    if command and args.kind not in ("lease", "quiet-phase"):
        parser.error(f"{args.kind} takes no command")
    args.command = command
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.kind == "list-commands":
        json.dump(COMMANDS, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    repo = Path(args.repo).resolve()
    args.project = args.project or str(repo)
    reader = Reader(repo, args.command_timeout_seconds)
    started = stamp(now())
    if args.kind == "agent-mail":
        prefix = Names(read_tracker(reader)).prefix
        result = read_agent_mail(reader, args, prefix, AGENT_MAIL_PARTS, args.agent)
    else:
        fixture = GUARDRAILS[args.kind](reader, args)
        # Dated by its start: the first answers are as old as the whole reading took.
        result = {
            "schema_version": SCHEMA_VERSION,
            "kind": args.kind,
            "generated_at": started,
            "sources": reader.sources,
            "fixture": {"fixture_id": f"live-{args.kind}-{started}", **fixture},
        }
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    for source in reader.sources:
        sys.stderr.write(
            f"[snapshot] {source['name']}: {source['rows']} rows, dated {source['dated']}, "
            f"from {source['from']}\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
