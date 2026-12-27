#!/usr/bin/env python3
"""
ATP-N7: Proof Lane Matrix Generator

Generates the CI matrix configuration for ATP proof lanes based on:
- Proof mode (smoke, full, release)
- Target platforms (linux, macos, windows)
- Lane definitions and dependencies
"""

import argparse
import json
import sys
from typing import Dict, List, Any

# ATP Proof Lane Definitions
#
# `guarantees` goes into the proof report. An entry that starts with "not proven" names
# something a lane is meant to show while its tests run no ATP code for it; the work is
# asupersync-bi2462.234. lanes/run_lane.sh holds the commands that really run.
PROOF_LANES = {
    # Fast Smoke Lanes (< 10 minutes total)
    "compile": {
        "name": "Compile Check",
        "description": "Basic compilation check across platforms",
        "timeout": "5m",
        "platforms": ["linux", "macos", "windows"],
        "commands": ["cargo check --all-targets", "cargo clippy -- -D warnings"],
        "artifacts": ["compile-log.txt"],
        "smoke": True,
        "full": True,
        "release": True,
        "guarantees": ["code compiles", "no clippy warnings"],
    },

    "unit": {
        "name": "Unit Tests",
        "description": "The unit tests of ATP",
        "timeout": "8m",
        "platforms": ["linux", "macos", "windows"],
        "commands": ["cargo test --lib --features test-internals -- atp::"],
        "artifacts": ["unit-test-results.xml", "coverage-report.json"],
        "smoke": True,
        "full": True,
        "release": True,
        "guarantees": ["every unit test in the ATP modules passes"],
    },

    "fmt": {
        "name": "Format Check",
        "description": "Code formatting validation",
        "timeout": "2m",
        "platforms": ["linux"],
        "commands": ["cargo fmt --check"],
        "artifacts": ["fmt-check.txt"],
        "smoke": True,
        "full": True,
        "release": True,
        "guarantees": ["consistent code formatting"],
    },

    # Full Proof Lanes (comprehensive testing)
    "atp_conformance": {
        "name": "ATP Protocol Conformance",
        "description": "QUIC protocol conformance and frame validation tests",
        "timeout": "20m",
        "platforms": ["linux", "macos", "windows"],
        "commands": [
            "cargo test --test atp_e2e_proof_suite conformance",
            "cargo test --test atp_native_quic_endpoint_contract"
        ],
        "artifacts": [
            "conformance-results.json",
            "frame-roundtrip-tests.log",
            "protocol-validation.log"
        ],
        "dependencies": ["compile", "unit"],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": [
            "QUIC frames and transport parameters survive encoding and decoding",
            "not proven: version negotiation, flow control, packet number spaces"
        ],
    },

    "atp_fuzz": {
        "name": "ATP Fuzz Testing",
        "description": "Fuzzing for QUIC frames and packet parsing",
        "timeout": "30m",
        "platforms": ["linux"],
        "commands": [
            "cargo test --test quic_frame_decode_robustness",
            "cargo test --test atp_e2e_proof_suite fuzz"
        ],
        "artifacts": [
            "fuzz-results.json",
            "fuzz-coverage.log",
            "crash-reports/"
        ],
        "dependencies": ["compile", "atp_conformance"],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": [
            "every QUIC frame type and packet header comes back unchanged, and is refused when "
            "cut short (except a Retry header, which has no length); the frame decoder neither "
            "panics nor hangs on 20,000 random buffers",
            "not proven: coverage-guided fuzzing"
        ],
    },

    "atp_e2e": {
        "name": "ATP E2E Proof Suite",
        "description": "End-to-end crash-resume and object transfer tests",
        "timeout": "45m",
        "platforms": ["linux", "macos"],
        "commands": [
            "cargo test --test atp_e2e_proof_suite",
            "cargo test --test atp_object_journal_e2e_proof_suite",
            "cargo test --features cli --test audit106_atp_relay_mailbox_swarm",
            "cargo test --features atp-cli,tls,test-internals --test atp_checkpoint_recovery "
            "--test atp_receiver_journal --test atp_sender_final_proof --test atpd_receiver_journal "
            "--test atpd_sender_checkpoint --test atpd_sender_journal"
        ],
        "artifacts": [
            "e2e-results.json",
            "crash-recovery-logs/",
            "obligation-leak-report.json",
            "failure-artifacts/"
        ],
        "dependencies": ["compile", "unit", "atp_conformance"],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": [
            "a relay, mailbox or swarm transfer between processes arrives intact, also after a kill",
            "the relay stores and sees no content, file name or digest",
            "an atpd-live transfer goes on after SIGKILL of the receiver before the first handshake, "
            "of either side before the end of the file, and of the receiver between commit and proof",
            "not proven: a kill at every single write, a power cut",
            "not proven: no obligation leaks (the tracker is the test's own)"
        ],
    },

    "atp_packet_lab": {
        "name": "ATP Packet Laboratory",
        "description": "Deterministic network scenario testing",
        "timeout": "25m",
        "platforms": ["linux"],
        "commands": [
            "cargo test --test atp_e2e_proof_suite packet_lab"
        ],
        "artifacts": [
            "packet-lab-results.json",
            "network-scenario-logs/",
            "loss-recovery-stats.json"
        ],
        "dependencies": ["compile", "atp_conformance"],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": ["not proven: loss recovery (prints statistics of a simulated network)"],
    },

    "dependency_audit": {
        "name": "Dependency Audit",
        "description": "Audit for prohibited external dependencies",
        "timeout": "10m",
        "platforms": ["linux"],
        "commands": [
            "scripts/ci/audit_dependencies.sh",
            "cargo tree --format json | scripts/ci/check_banned_deps.py"
        ],
        "artifacts": [
            "dependency-report.json",
            "banned-deps-check.log"
        ],
        "dependencies": [],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": [
            "no external QUIC stacks",
            "no Tokio runtime in ATP core",
            "allowed dependency versions"
        ],
        "features": [],
    },

    "platform_caps": {
        "name": "Platform Capabilities",
        "description": "Platform-specific feature and capability validation",
        "timeout": "15m",
        "platforms": ["linux", "macos", "windows"],
        "commands": [
            "cargo test --test atp_cross_platform_capability"
        ],
        "artifacts": [
            "platform-report.json",
            "capability-matrix.json"
        ],
        "dependencies": ["compile", "unit"],
        "smoke": False,
        "full": True,
        "release": True,
        "guarantees": ["platform capabilities are detected and reported"],
    },

    # Release Proof Lanes (extended/stress testing)
    "atp_stress": {
        "name": "ATP Stress Testing",
        "description": "Extended stress and load testing",
        "timeout": "90m",
        "platforms": ["linux"],
        "commands": [],
        "artifacts": [
            "stress-test-results.json",
            "performance-metrics.json",
            "memory-usage-report.json"
        ],
        "dependencies": ["atp_e2e", "atp_packet_lab"],
        "smoke": False,
        "full": False,
        "release": True,
        "guarantees": ["not proven: behaviour under load (run_lane.sh has no such lane)"],
    },

    "atp_security": {
        "name": "ATP Security Testing",
        "description": "Security and adversarial testing",
        "timeout": "60m",
        "platforms": ["linux"],
        "commands": [
            "cargo test --features atp-cli,tls --test atpd_live_cli",
            "cargo test --features atp-cli,tls,atpd-daemon --test atp_cli_quic_loopback -- atpd_quic"
        ],
        "artifacts": [
            "security-report.json",
            "vulnerability-scan.json"
        ],
        "dependencies": ["atp_e2e", "atp_fuzz"],
        "smoke": False,
        "full": False,
        "release": True,
        "guarantees": [
            "atpd-live refuses expired, revoked and unlisted certificates, wrong server names, "
            "and a replayed transfer, also after its process died",
            "against atpd's QUIC listener, someone on the path cannot change or repeat a transfer, "
            "nor lead `atp send` to an untrusted daemon or, without its opt-in, to plaintext",
            "not proven: atpd's plaintext listener, which has no key (asupersync-bi2462.174)"
        ],
    },

    "atp_benchmarks": {
        "name": "ATP Benchmarks",
        "description": "Performance benchmarking and regression detection",
        "timeout": "45m",
        "platforms": ["linux"],
        "commands": [
            "cargo bench --features benchmark-adapters,criterion-benches --bench atp_lab_benchmarks -- --test"
        ],
        "artifacts": [
            "benchmark-results.json",
            "performance-comparison.json",
            "regression-report.json"
        ],
        "dependencies": ["atp_e2e"],
        "smoke": False,
        "full": False,
        "release": True,
        "guarantees": [
            "the benchmarks run",
            "not proven: no regressions (`--test` measures nothing)"
        ],
    },
}

# Platform configurations
PLATFORM_CONFIG = {
    "linux": {
        "runner": "ubuntu-latest",
        "platform_script": "linux",
        "features": ["io-uring", "epoll", "native-sockets"],
    },
    "macos": {
        "runner": "macos-latest",
        "platform_script": "macos",
        "features": ["kqueue", "native-sockets"],
    },
    "windows": {
        "runner": "windows-latest",
        "platform_script": "windows",
        "features": ["iocp", "winsock"],
    },
}

def generate_matrix(mode: str, platforms: List[str]) -> Dict[str, Any]:
    """Generate the CI matrix for the given mode and platforms."""

    matrix = {
        "smoke": [],
        "full": [],
        "release": []
    }

    target_platforms = platforms if platforms else ["linux", "macos", "windows"]

    for lane_id, lane_config in PROOF_LANES.items():
        # Check if lane should run in the requested mode
        if mode == "smoke" and not lane_config.get("smoke", False):
            continue
        if mode == "full" and not lane_config.get("full", False):
            continue
        if mode == "release" and not lane_config.get("release", False):
            continue

        # Generate matrix entries for applicable platforms
        for platform in target_platforms:
            if platform not in lane_config["platforms"]:
                continue

            if platform not in PLATFORM_CONFIG:
                continue

            platform_config = PLATFORM_CONFIG[platform]

            matrix_entry = {
                "lane": {
                    "id": lane_id,
                    "name": lane_config["name"],
                    "description": lane_config["description"],
                    "timeout": lane_config["timeout"],
                    "commands": lane_config["commands"],
                    "artifacts": lane_config["artifacts"],
                    "guarantees": lane_config["guarantees"],
                },
                "platform": platform_config["runner"],
                "platform_script": platform_config["platform_script"],
                "features": platform_config["features"] + lane_config.get("features", []),
                "dependencies": lane_config.get("dependencies", []),
            }

            # Add to appropriate mode matrix
            if lane_config.get("smoke", False):
                matrix["smoke"].append(matrix_entry.copy())
            if lane_config.get("full", False):
                matrix["full"].append(matrix_entry.copy())
            if lane_config.get("release", False):
                matrix["release"].append(matrix_entry.copy())

    return matrix

def main():
    parser = argparse.ArgumentParser(description="Generate ATP proof lane matrix")
    parser.add_argument("--mode", choices=["smoke", "full", "release"],
                      default="smoke", help="Proof mode")
    parser.add_argument("--platforms", default="linux,macos,windows",
                      help="Comma-separated list of platforms")
    parser.add_argument("--output", default="matrix.json",
                      help="Output file for matrix JSON")

    args = parser.parse_args()

    platforms = [p.strip() for p in args.platforms.split(",")]
    matrix = generate_matrix(args.mode, platforms)

    with open(args.output, 'w') as f:
        json.dump(matrix, f, indent=2)
        f.write("\n")

    print(f"Generated {args.mode} matrix with {len(matrix[args.mode])} entries")
    print(f"Matrix written to {args.output}")

if __name__ == "__main__":
    main()
