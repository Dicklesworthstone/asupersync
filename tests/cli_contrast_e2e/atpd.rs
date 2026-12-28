//! `atpd`: the daemon, and the commands that prepare it, ask about it and end it.
//!
//! The program prints text, so a field is what stands behind a few words of it.

use crate::GAP;
use crate::cli_contrast::{Answer, Ask, Place, Row, known_gap, row};
use crate::services::until_stopped;
use crate::workspace::cut;
use serde_json::json;

/// Both files are in the folder of the run, not in those of the system.
pub const OPTIONS: &[&str] = &["--config", "atpd.toml", "--pid-file", "atpd.pid"];

const KEYS: &str = "data/identity/private.key";

/// The daemon refuses a configuration that lacks a part.
fn configure(place: &Place) {
    let config = json!({
        "identity": {
            "peer_id": "peer-uninitialized",
            "private_key_path": place.arg(KEYS),
            "device_name": "cli-contrast",
            "team_memberships": [],
        },
        "network": {
            "bind_addr": "127.0.0.1:0",
            "enable_quic": false,
            "enable_relay": false,
            "enable_mailbox": false,
            "discovery": {
                "enable_local": false,
                "enable_relay_discovery": false,
                "relay_servers": [],
                "bootstrap_peers": [],
            },
        },
        "storage": {
            "data_dir": place.arg("data"),
            "cache_dir": place.arg("data/cache"),
            "max_cache_size": 1_048_576,
            "cache_retention_secs": 60,
            "journal": {
                "enable": true,
                "journal_path": place.arg("data/journal"),
                "max_journal_size": 1_048_576,
                "rotation_policy": "daily",
            },
        },
        "transfers": {
            "max_concurrent": 2,
            "default_timeout_secs": 30,
            "max_transfer_size": 1_048_576,
            "enable_bandwidth_limit": false,
        },
        "service": {
            "auto_start": false,
            "restart_policy": "Never",
            "shutdown_timeout_secs": 30,
            "health_check": {
                "enable": false,
                "interval_secs": 30,
                "timeout_secs": 1,
                "failure_threshold": 1,
            },
        },
        "diagnostics": {
            "enable_metrics": true,
            "metrics_bind": "127.0.0.1:0",
            "enable_debug": false,
            "logging": { "level": "info", "format": "json" },
        },
    });
    let config = toml::to_string(&config).expect("a TOML text");
    place.write("atpd.toml", config);
}

/// A folder with an identity of its own.
fn identity(place: &Place, folder: &str) {
    let mut command = place.program("atpd");
    command.args(OPTIONS);
    command.args(["init", "--new-identity", "--data-dir", folder]);
    let done = place.run(&mut command);
    assert_eq!(done.exit, Some(0), "to prepare the subject: {done:?}");
}

fn configured(place: &Place) {
    configure(place);
    identity(place, "data");
}

/// In the broken place the file with the identity ends too early.
fn known(place: &Place) {
    configured(place);
    cut(place, KEYS);
}

/// In the broken place somebody has been here before.
fn taken(place: &Place) {
    configure(place);
    if place.broken {
        identity(place, "data");
    }
}

fn from_elsewhere(place: &Place) {
    configure(place);
    identity(place, "elsewhere");
    cut(place, "elsewhere/identity/private.key");
}

fn daemon(place: &Place) -> Result<String, Answer> {
    let mut command = place.program("atpd");
    command.args(OPTIONS).arg("start");
    let ready = "ATP daemon diagnostics endpoint started";
    place.serve(&mut command, ready, &['\n'])
}

fn start(place: &Place) -> Answer {
    known(place);
    until_stopped(place, daemon(place))
}

/// A daemon that runs. In the broken place it is long gone, and the system has given its number to
/// another program.
fn at_work(place: &Place) {
    configured(place);
    let started = if place.broken {
        let mut other = place.program("sh");
        other.args(["-c", "echo $$ > atpd.pid; echo ready; exec sleep 600"]);
        place.serve(&mut other, "ready", &['\n'])
    } else {
        daemon(place)
    };
    started.expect("a process with this number");
}

fn ask_about_it(place: &Place) -> Answer {
    at_work(place);
    place.ask("")
}

/// The command waits until the process is gone, and that needs somebody to take note of its end.
fn stop(place: &Place) -> Answer {
    at_work(place);
    if place.broken {
        return place.ask("");
    }
    std::thread::scope(|scope| {
        let ended = scope.spawn(|| place.service_ends());
        let answer = place.ask("");
        let ended = ended.join().expect("the end of the daemon");
        assert_eq!(ended.exit, Some(0), "the daemon: {ended:?}");
        answer
    })
}

fn reload(place: &Place) -> Answer {
    let answer = ask_about_it(place);
    if !place.broken {
        place.hear("ATP daemon configuration reloaded");
    }
    answer
}

const ANOTHER: &str = "the number belongs to another program";
const CUT: &str = "the file with the identity ends too early";

pub const DAEMON: &[Row] = &[
    row(
        "start",
        CUT,
        Ask::Steps(start),
        [0, 1],
        "~Stopping ATP ",
        ["daemon...", "-"],
    ),
    row(
        "stop",
        ANOTHER,
        Ask::Steps(stop),
        [0, 0],
        "~ATP daemon stopped ",
        ["successfully", "-"],
    ),
    row(
        "status",
        ANOTHER,
        Ask::Steps(ask_about_it),
        [0, 0],
        "~ATP daemon: STOPPED ",
        ["-", "(stale PID file)"],
    ),
    row(
        "reload",
        ANOTHER,
        Ask::Steps(reload),
        [0, 1],
        "~, config: ",
        ["atpd.toml)", "-"],
    ),
    row(
        "diagnostics",
        CUT,
        Ask::Files(known, ""),
        [0, 0],
        "~Status: identity unavailable: ",
        ["-", "*"],
    ),
    row(
        "init",
        "the folder has an identity already",
        Ask::Files(taken, "--new-identity --data-dir data"),
        [0, 1],
        "~ATP daemon initialization ",
        ["complete", "-"],
    ),
    row(
        "identity show",
        CUT,
        Ask::Files(known, ""),
        [0, 0],
        "~✅ Valid ",
        ["key store", "-"],
    ),
    row(
        "identity generate",
        "there is an identity already",
        Ask::Files(taken, ""),
        [0, 1],
        "~Generated ATP ",
        ["daemon identity", "-"],
    ),
    row(
        "identity import",
        CUT,
        Ask::Files(from_elsewhere, "elsewhere/identity/private.key"),
        [0, 1],
        "~Imported ATP ",
        ["daemon identity", "-"],
    ),
    row(
        "identity export",
        CUT,
        Ask::Files(known, "copy.key"),
        [0, 1],
        "~Exported ATP ",
        ["daemon identity", "-"],
    ),
];

/// Any process with the number of the daemon counts as the daemon.
pub const GAPS: &[Row] = &[known_gap(
    GAP,
    row(
        "diagnostics",
        ANOTHER,
        Ask::Steps(ask_about_it),
        [0, 0],
        "~Status: ❌ STOPPED ",
        ["-", "(stale PID file)"],
    ),
)];
