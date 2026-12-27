#!/usr/bin/env python3
"""Emit deterministic stale in-progress bead reaper reports.

The helper judges the bead rows and the Agent Mail state that it is given: a
snapshot of today's state that scripts/swarm_live_snapshot.py has read (--live),
or a checked fixture (--fixture). Report mode is the default and only produces dry-run
evidence. Apply mode must be requested explicitly and still only emits
deterministic post-mutation objects to stdout; it does not rewrite
`.beads/issues.jsonl`, run br/bv, inspect Git, or contact Agent Mail.
"""

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "stale-in-progress-bead-reaper-report-v1"
FIXTURE_SCHEMA_VERSION = "stale-in-progress-bead-reaper-fixture-v1"
CONTRACT_SCHEMA_VERSION = "stale-in-progress-bead-reaper-contract-v1"
LIVE_SCHEMA_VERSION = "swarm-live-snapshot-v1"
LIVE_KIND = "reaper"
MAX_LIVE_AGE_SECONDS = 3600

GLOBAL_FORBIDDEN_ACTIONS = [
    "do-not-create-branches",
    "do-not-create-worktrees",
    "do-not-edit-peer-dirty-files",
    "do-not-apply-without-explicit-mode",
    "do-not-reopen-live-agent-work",
    "do-not-reopen-recently-updated-work",
    "do-not-reopen-ambiguous-ownership",
    "do-not-rewrite-beads-jsonl-in-place",
]

GLOBAL_NON_CLAIMS = [
    "This report classifies stale tracker ownership; it does not prove source correctness.",
    "Fixture snapshots do not override live br, bv, Git, or Agent Mail state.",
    "Dry-run reopen candidates are advisory until reviewed and applied through the normal tracker workflow.",
    "Apply-mode output is a deterministic mutation receipt; it does not commit, push, or reserve files.",
]

CLASSIFICATION_CATALOG: dict[str, dict[str, Any]] = {
    "stale-reopen-candidate": {
        "severity": 40,
        "recommended_action": "review-and-optionally-reopen",
        "operator_action": "Review the stale evidence, then reopen only through an explicit apply workflow.",
    },
    "live-agent-excluded": {
        "severity": 80,
        "recommended_action": "leave-live-agent-claim-intact",
        "operator_action": "The assignee appears active; coordinate before touching the bead.",
    },
    "recent-update-excluded": {
        "severity": 70,
        "recommended_action": "wait-for-inactivity-threshold",
        "operator_action": "The bead is too recent to reopen under the configured threshold.",
    },
    "missing-timestamp-refused": {
        "severity": 90,
        "recommended_action": "repair-or-refresh-tracker-row",
        "operator_action": "Do not reopen rows with missing or unparseable timestamps.",
    },
    "malformed-row-refused": {
        "severity": 100,
        "recommended_action": "repair-malformed-tracker-row",
        "operator_action": "Do not mutate malformed rows; repair or refresh the tracker export first.",
    },
    "ambiguous-ownership-refused": {
        "severity": 85,
        "recommended_action": "resolve-ownership-before-reopen",
        "operator_action": "Do not reopen until the assignee can be matched to an inactive known agent.",
    },
    "non-in-progress-ignored": {
        "severity": 10,
        "recommended_action": "no-reaper-action",
        "operator_action": "The row is not in progress, so the stale reaper should ignore it.",
    },
}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def string(value: Any) -> str:
    return value if isinstance(value, str) else ""


def string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def dict_list(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def int_value(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def bool_value(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off"}:
            return False
    return default


def parse_timestamp(value: str) -> dt.datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def age_seconds(generated_at: str, updated_at: str) -> int | None:
    parsed_now = parse_timestamp(generated_at)
    parsed_then = parse_timestamp(updated_at)
    if parsed_now is None or parsed_then is None:
        return None
    return max(0, int((parsed_now - parsed_then).total_seconds()))


def load_fixture(path: Path) -> dict[str, Any]:
    value = load_json(path)
    if not isinstance(value, dict):
        raise SystemExit(f"{path}: fixture must be a JSON object")
    fixture = value.get("fixture") if isinstance(value.get("fixture"), dict) else value
    if fixture.get("schema_version") != FIXTURE_SCHEMA_VERSION:
        raise SystemExit(
            f"{path}: fixture schema_version must be {FIXTURE_SCHEMA_VERSION}"
        )
    return fixture


def active_agent_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    agents: dict[str, dict[str, Any]] = {}
    for agent in dict_list(fixture.get("active_agents")):
        name = string(agent.get("name"))
        if name:
            agents[name] = agent
    return agents


def issue_updated_at(issue: dict[str, Any]) -> str:
    return string(issue.get("updated_at") or issue.get("last_activity_at"))


def last_sign_of_work(issue: dict[str, Any]) -> dict[str, str]:
    """The newest dated sign that the bead is worked on. A fixture row has only its update."""
    signs = [{"kind": "update", "at": issue_updated_at(issue), "ref": ""}]
    evidence = issue.get("evidence")
    for kind, seen in (evidence if isinstance(evidence, dict) else {}).items():
        if isinstance(seen, dict) and parse_timestamp(string(seen.get("at"))):
            signs.append({"kind": kind, "at": seen["at"], "ref": string(seen.get("ref"))})
    if parse_timestamp(signs[0]["at"]) is None:
        return signs[0]
    return max(signs, key=lambda sign: parse_timestamp(sign["at"]))


def planned_reopen_mutation(
    issue: dict[str, Any],
    generated_at: str,
    reason: str,
) -> dict[str, Any]:
    issue_id = string(issue.get("id"))
    return {
        "id": issue_id,
        "from_status": "in_progress",
        "to_status": "open",
        "clear_assignee": True,
        "updated_at": generated_at,
        "close_reason": None,
        "comment": (
            f"Reopened by stale in-progress reaper dry-run/apply receipt: {reason}"
        ),
    }


def resulting_issue(
    issue: dict[str, Any],
    mutation: dict[str, Any],
    apply_mode: bool,
) -> dict[str, Any] | None:
    if not apply_mode:
        return None
    result = dict(issue)
    result["status"] = mutation["to_status"]
    result["updated_at"] = mutation["updated_at"]
    result.pop("assignee", None)
    result["stale_reaper_applied"] = True
    result["stale_reaper_comment"] = mutation["comment"]
    return result


def malformed_reasons(issue: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if not string(issue.get("id")):
        reasons.append("missing-id")
    if not string(issue.get("status")):
        reasons.append("missing-status")
    if string(issue.get("status")) == "in_progress" and "assignee" not in issue:
        reasons.append("missing-assignee-field")
    return reasons


def classify_issue(
    issue: dict[str, Any],
    fixture: dict[str, Any],
    generated_at: str,
    apply_mode: bool,
) -> dict[str, Any]:
    threshold = int_value(fixture.get("inactivity_threshold_seconds"), 604800)
    agents = active_agent_map(fixture)
    issue_id = string(issue.get("id"))
    malformed = malformed_reasons(issue)
    classification = ""
    blockers: list[str] = []
    candidate = False
    explicit_apply_required = True
    mutation: dict[str, Any] | None = None
    last_sign = last_sign_of_work(issue)
    age = age_seconds(generated_at, last_sign["at"])
    evidence = issue.get("evidence") if isinstance(issue.get("evidence"), dict) else {}
    held = evidence.get("reservation")

    if malformed:
        classification = "malformed-row-refused"
        blockers = malformed
    elif string(issue.get("status")) != "in_progress":
        classification = "non-in-progress-ignored"
        explicit_apply_required = False
        blockers = [f"status={string(issue.get('status'))}"]
    else:
        assignee = string(issue.get("assignee"))
        if age is None:
            classification = "missing-timestamp-refused"
            blockers = ["missing-or-unparseable-updated-at"]
        elif held:
            classification = "live-agent-excluded"
            blockers = [f"reservation-held:{held['agent']}:{held['path']}"]
        elif assignee not in agents and (assignee or not evidence):
            classification = "ambiguous-ownership-refused"
            blockers = [f"assignee-not-in-active-agent-snapshot:{assignee or '<empty>'}"]
        elif bool_value(agents.get(assignee, {}).get("active"), False):
            classification = "live-agent-excluded"
            blockers = [f"assignee-active:{assignee}"]
        elif age < threshold:
            classification = "recent-update-excluded"
            blockers = [f"age={age}s", f"threshold={threshold}s"]
        else:
            classification = "stale-reopen-candidate"
            candidate = True
            blockers = []
            reason = f"assignee={assignee or '<none>'}; age={age}s; threshold={threshold}s"
            mutation = planned_reopen_mutation(issue, generated_at, reason)

    catalog = CLASSIFICATION_CATALOG[classification]
    row = {
        "issue_id": issue_id,
        "title": string(issue.get("title")),
        "classification": classification,
        "severity": catalog["severity"],
        "recommended_action": catalog["recommended_action"],
        "operator_action": catalog["operator_action"],
        "status": string(issue.get("status")),
        "assignee": string(issue.get("assignee")),
        "updated_at": issue_updated_at(issue),
        "age_seconds": age,
        "last_sign_of_work": last_sign,
        "evidence": evidence,
        "owner": agents.get(string(issue.get("assignee")), {}),
        "threshold_seconds": threshold,
        "candidate": candidate,
        "apply_allowed": candidate,
        "apply_mode": apply_mode,
        "applied": bool(candidate and apply_mode),
        "explicit_apply_required": explicit_apply_required,
        "planned_mutation": mutation,
        "resulting_issue": resulting_issue(issue, mutation, apply_mode) if mutation else None,
        "blockers": sorted(set(blockers)),
        "forbidden_actions": list(GLOBAL_FORBIDDEN_ACTIONS),
        "evidence_does_not_prove": list(GLOBAL_NON_CLAIMS),
    }
    return row


def load_live(source: str) -> tuple[dict[str, Any], str]:
    """Read a snapshot of scripts/swarm_live_snapshot.py from a file, or from stdin for `-`.

    Returns it with the moment of its arrival. A pipe starts both programs at once, and the
    snapshot can take many minutes, so a clock read before it would be that much too early.
    """
    try:
        value = json.load(sys.stdin) if source == "-" else load_json(Path(source))
    except (OSError, ValueError) as err:
        raise SystemExit(f"--live {source}: no snapshot: {err}") from err
    fixture = value.get("fixture") if isinstance(value, dict) else None
    if (
        not isinstance(fixture, dict)
        or value.get("schema_version") != LIVE_SCHEMA_VERSION
        or value.get("kind") != LIVE_KIND
        or fixture.get("schema_version") != FIXTURE_SCHEMA_VERSION
    ):
        raise SystemExit(f"--live {source}: not a `swarm_live_snapshot.py {LIVE_KIND}` snapshot")
    now = utc_now()
    age = seconds_old(string(value.get("generated_at")), now)
    if age is None or not -60 <= age <= MAX_LIVE_AGE_SECONDS:
        raise SystemExit(
            f"--live {source}: read at {value.get('generated_at')}; a snapshot older than "
            "one hour, or from the future, does not count as today's state"
        )
    return value, now


def seconds_old(value: str, now: str) -> int | None:
    then, current = parse_timestamp(value), parse_timestamp(now)
    return int((current - then).total_seconds()) if then and current else None


def load_input(args: argparse.Namespace) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """The state to judge, the moment at which to judge it, and where the state comes from."""
    if args.fixture:
        fixture = load_fixture(args.fixture)
        dates = re.findall(r"\d{4}-\d\d-\d\d(?=T\d)", json.dumps(fixture))
        origin = {
            "data_source": "fixture",
            "source": f"fixture ({max(dates, default='undated')})",
            "sources": [],
        }
        return fixture, args.generated_at or utc_now(), origin
    snapshot, now = load_live(args.live)
    read_at = snapshot["generated_at"]
    origin = {
        "data_source": "live",
        "source": f"live ({read_at}, {seconds_old(read_at, now)} s old)",
        "sources": [
            {**row, "age_seconds": seconds_old(string(row.get("dated")), now)}
            for row in dict_list(snapshot.get("sources"))
        ],
    }
    return snapshot["fixture"], now, origin


def build_report(fixture: dict[str, Any], generated_at: str, mode: str) -> dict[str, Any]:
    apply_mode = mode == "apply"
    rows = [
        classify_issue(issue, fixture, generated_at, apply_mode)
        for issue in dict_list(fixture.get("issues"))
    ]
    rows.sort(
        key=lambda row: (
            -int_value(row.get("severity")),
            string(row.get("issue_id")),
            string(row.get("title")),
        )
    )
    classification_counts = {
        classification: 0 for classification in CLASSIFICATION_CATALOG
    }
    for row in rows:
        classification_counts[string(row.get("classification"))] += 1
    candidates = [row for row in rows if bool_value(row.get("candidate"))]
    refused = [
        row
        for row in rows
        if string(row.get("classification")).endswith("-refused")
        or string(row.get("classification")) in {
            "live-agent-excluded",
            "recent-update-excluded",
        }
    ]
    summary = {
        "issue_count": len(rows),
        "candidate_count": len(candidates),
        "would_reopen": len(candidates) if not apply_mode else 0,
        "applied_reopen": len(candidates) if apply_mode else 0,
        "refused_or_excluded": len(refused),
        "ignored": sum(
            1 for row in rows if string(row.get("classification")) == "non-in-progress-ignored"
        ),
        "highest_severity_issue": string(rows[0].get("issue_id")) if rows else "",
        "classification_counts": classification_counts,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "fixture_id": string(fixture.get("fixture_id")),
        "generated_at": generated_at,
        "mode": mode,
        "inactivity_threshold_seconds": int_value(
            fixture.get("inactivity_threshold_seconds"), 604800
        ),
        "active_agent_snapshot_id": string(fixture.get("active_agent_snapshot_id")),
        "classification_catalog": CLASSIFICATION_CATALOG,
        "policy": {
            "forbidden_actions": list(GLOBAL_FORBIDDEN_ACTIONS),
            "non_claims": list(GLOBAL_NON_CLAIMS),
        },
        "summary": summary,
        "rows": rows,
    }


def comma_or_dash(values: list[str]) -> str:
    return ", ".join(values) if values else "-"


def source_lines(report: dict[str, Any]) -> list[str]:
    name = "Snapshot" if report["data_source"] == "live" else "Fixture"
    lines = [f"- {name}: `{report['fixture_id']}`", f"- Source: `{report['source']}`"]
    for row in report["sources"]:
        lines.append(
            f"- Read: {row['name']}, {row['rows']} rows, {row['age_seconds']} s old, "
            f"from `{row['from']}`"
        )
    return lines


def evidence_line(row: dict[str, Any]) -> str:
    sign, owner = row["last_sign_of_work"], row["owner"]
    seen = {key: value for key, value in row["evidence"].items() if value}
    missing = sorted({"commit", "comment", "message", "reservation"} - set(seen))
    line = f"- {row['issue_id']}: last {sign['kind']} {sign['at']}"
    line += f" ({sign['ref']})" if sign["ref"] else ""
    line += f"; no {', '.join(missing)}" if missing else ""
    if not row["assignee"]:
        return f"{line}; no owner"
    if not string(owner.get("last_active_at")):
        return f"{line}; owner {row['assignee']} never seen"
    return f"{line}; owner {row['assignee']} last seen {owner['last_active_at']} ({owner['seen_in']})"


def markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Stale In-Progress Bead Reaper Report",
        "",
        *source_lines(report),
        f"- Generated at: `{report['generated_at']}`",
        f"- Mode: `{report['mode']}`",
        f"- Inactivity threshold: {report['inactivity_threshold_seconds']} seconds",
        f"- Issues inspected: {summary['issue_count']}",
        f"- Reopen candidates: {summary['candidate_count']}",
        f"- Would reopen: {summary['would_reopen']}",
        f"- Applied reopen: {summary['applied_reopen']}",
        f"- Refused or excluded: {summary['refused_or_excluded']}",
        f"- Highest severity issue: `{summary['highest_severity_issue']}`",
        "",
        "| Issue | Classification | Assignee | Age seconds | Action | Applied | Blockers |",
        "|---|---|---|---:|---|---:|---|",
    ]
    for row in report["rows"]:
        age = row["age_seconds"] if row["age_seconds"] is not None else "-"
        lines.append(
            "| {issue} | `{classification}` | {assignee} | {age} | `{action}` | {applied} | {blockers} |".format(
                issue=row["issue_id"] or "-",
                classification=row["classification"],
                assignee=row["assignee"] or "-",
                age=age,
                action=row["recommended_action"],
                applied="yes" if row["applied"] else "no",
                blockers=comma_or_dash(row["blockers"]),
            )
        )
    if report["data_source"] == "live":
        lines.extend(["", "## Evidence for the Candidates", ""])
        lines.extend(evidence_line(row) for row in report["rows"] if row["candidate"])
    lines.extend(["", "## Forbidden Actions", ""])
    for action in report["policy"]["forbidden_actions"]:
        lines.append(f"- `{action}`")
    lines.extend(["", "## Non-Claims", ""])
    for non_claim in report["policy"]["non_claims"]:
        lines.append(f"- {non_claim}")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit a stale in-progress bead reaper report."
    )
    state = parser.add_mutually_exclusive_group(required=True)
    state.add_argument(
        "--live",
        metavar="FILE",
        help=f"snapshot of `scripts/swarm_live_snapshot.py {LIVE_KIND}`, or - for stdin",
    )
    state.add_argument(
        "--fixture",
        type=Path,
        help="fixture JSON or contract artifact containing a fixture object",
    )
    parser.add_argument(
        "--generated-at",
        help="moment of the report for a fixture run (default: now)",
    )
    parser.add_argument(
        "--mode",
        choices=["report", "apply"],
        default="report",
        help="report is dry-run only; apply emits deterministic post-mutation receipts",
    )
    parser.add_argument(
        "--output",
        choices=["json", "markdown"],
        default="json",
        help="output format",
    )
    args = parser.parse_args(argv)
    if args.live and args.generated_at:
        parser.error("--generated-at belongs to --fixture; a live report is judged at this moment")
    if args.live and args.mode == "apply":
        parser.error("--mode apply is for fixtures; reopen a live bead with br after a review")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    fixture, generated_at, origin = load_input(args)
    report = {**build_report(fixture, generated_at, args.mode), **origin}
    if args.output == "json":
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(markdown_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
