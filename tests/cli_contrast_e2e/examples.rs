//! The examples in the help texts, typed as they stand there. Only what a reader has to replace is
//! replaced: the folders below `/srv`, the ports and the transfer ID.

use crate::cli_contrast::{Answer, Ask, Place, Row, row};
use crate::services::until_stopped;
use std::process::Command;

/// The commands that this help text shows, in their order.
fn shown(place: &Place, program: &str, command: &str) -> Vec<String> {
    let mut help = place.program(program);
    let help = place.run(help.args(command.split(' ')).arg("--help"));
    let help = help.stdout.replace("\\\n", " ");
    let lines = help.lines().map(str::trim);
    let commands = lines.filter(|line| line.starts_with("asupersync ") || line.starts_with("atp "));
    commands.map(str::to_owned).collect()
}

fn typed(place: &Place, line: &str) -> Command {
    let mut words = line.split_whitespace();
    let mut command = place.program(words.next().expect("a program"));
    command.args(words);
    command
}

/// Runs a step that prepares the next one.
fn done(place: &Place, line: &str) -> Answer {
    let answer = place.run(&mut typed(place, line));
    assert_eq!(answer.exit, Some(0), "{answer:?}");
    answer
}

/// The first example reports a change and ends, the second one applies it. In the broken place both
/// sides get a new file with the same name.
fn local_watch(place: &Place) -> Answer {
    let shown = shown(place, "atp", "local-watch");
    let [report, apply] = shown.as_slice() else {
        panic!("two examples: {shown:?}");
    };
    let command = |line: &str| typed(place, &line.replace("/srv/", &place.arg("srv/")));
    for folder in ["local", "peer", "history", "recovery"] {
        let folder = format!("srv/{folder}");
        std::fs::create_dir_all(place.path(&folder)).expect("create a folder");
        place.mode(&folder, 0o700);
    }
    let first = place.serve(&mut command(report), "\"event\":\"review\"", &['\n']);
    first.expect("a review of two empty folders");
    place.write("srv/local/notes.txt", "a new file");
    if place.broken {
        place.write("srv/peer/notes.txt", "another new file");
    }
    let reported = place.service_ends();
    assert_eq!(reported.exit, Some(0), "{reported:?}");

    let applied = place.serve(&mut command(apply), "\"event\":\"application\"", &['\n']);
    until_stopped(place, applied)
}

/// From the film to Bob, with two donors. The tunnel in step 5 is not needed on one machine. Bob
/// has a folder of his own, and in the broken place another secret than Alice.
fn swarm(place: &Place) -> Answer {
    let shown = shown(place, "asupersync", "atp swarm");
    let [token, secret, seal, donor, get] = shown.as_slice() else {
        panic!("five commands: {shown:?}");
    };
    place.write("film.mkv", "a short film");
    done(place, token);
    done(place, secret);
    let id = done(place, seal).field("/transfer_id");
    let read = |name: &str| std::fs::read_to_string(place.path(name)).expect("a file to copy");
    place.secret("bob/bob.token", &read("bob.token"));
    if place.broken {
        done(place, "asupersync atp keygen --secret-file other.secret");
        place.secret("bob/e2e.secret", &read("other.secret"));
    } else {
        place.secret("bob/e2e.secret", &read("e2e.secret"));
    }

    let mut get = get.replace("--transfer-id ID", &format!("--transfer-id {id}"));
    for tunnel in ["127.0.0.1:9001", "127.0.0.1:9002"] {
        let mut donor = typed(place, &donor.replace(":9000", ":0"));
        let address = place.serve(&mut donor, "\"listen_addr\":\"", &['"']);
        get = get.replace(tunnel, &address.expect("a donor"));
    }
    place.run(typed(place, &get).current_dir(place.path("bob")))
}

pub const EXAMPLES: &[Row] = &[
    row(
        "atp local-watch --help",
        "both sides have a new file with the same name",
        Ask::Steps(local_watch),
        [0, 1],
        "!/type",
        ["-", "atp_local_watch_incomplete"],
    ),
    row(
        "atp swarm --help",
        "Bob has another secret than Alice",
        Ask::Steps(swarm),
        [0, 2],
        "!/type",
        ["-", "atp_integrity_failed"],
    ),
];
