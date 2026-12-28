//! The commands of the `atp` program, each against a real peer on the loopback address.
//!
//! `atp live` has a module of its own.

use crate::atp_files::local;
use crate::cli_contrast::{Answer, Ask, Place, Row, row};
use crate::services::{on_the_way, until_stopped};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

/// Made of `~`, so that [`on_the_way`] can tell it from everything around it.
fn film() -> String {
    "~".repeat(64 * 1024)
}

/// The copy of somebody else. In the broken place its first byte is another one.
fn copy(place: &Place) {
    let film = film();
    let other = format!("!{}", &film[1..]);
    place.plant("copy/film.mkv", film, other);
}

fn atp(place: &Place, words: &str) -> Command {
    let mut command = place.program("atp");
    command.args(words.split_whitespace());
    command
}

/// Starts a receiver and returns its address.
fn receiver(place: &Place, words: &str) -> Result<String, Answer> {
    let words = format!("{words} --listen 127.0.0.1:0");
    place.serve(&mut atp(place, &words), " listening on ", &[',', ' '])
}

// ---- One sender, one receiver ----

/// Sends the film. In the broken place one byte of it changes on its way.
fn send(place: &Place) -> Answer {
    place.write("film.mkv", film());
    let receiver = receiver(place, "recv inbox --once").expect("a receiver");
    let way = on_the_way(receiver, place.broken);
    place.run(&mut atp(place, &format!("send film.mkv {way}")))
}

fn recv(place: &Place) -> Answer {
    send(place);
    place.service_ends()
}

fn serve(place: &Place) -> Answer {
    if place.broken {
        place.write("inbox", "a file where the folder belongs");
    }
    until_stopped(place, receiver(place, "serve inbox"))
}

fn new_key(place: &Place) -> String {
    let made = place.run(&mut atp(place, "rq-keygen"));
    let key = made.stdout.trim();
    place.hide(key);
    key.to_owned()
}

/// The command prints nothing but a key. Two of them have to be good for a transfer if they come
/// from one run, and must not be if they come from two.
fn keygen(place: &Place) -> Answer {
    place.write("film.mkv", film());
    let ours = new_key(place);
    let theirs = if place.broken {
        new_key(place)
    } else {
        ours.clone()
    };
    let with = |key: &str| format!("--transport rq --rq-auth-key-hex {key}");
    let receiver = receiver(place, &format!("recv inbox --once {}", with(&ours)));
    let receiver = receiver.expect("a receiver");
    let words = format!("send film.mkv {receiver} {}", with(&theirs));
    place.run(&mut atp(place, &words))
}

// ---- Through ssh ----

/// Stands for `ssh` with a host that is this machine: `ssh OPTIONS -- HOST COMMAND`. With `-G` it
/// prints the settings that `atp` demands before it trusts the channel with a key.
const SSH: &str = r#"#!/bin/sh
while [ "$1" != -- ]; do
    [ "$1" = -G ] && settings=1
    shift
done
if [ "$settings" ]; then
    printf '%s\n' 'batchmode yes' 'requesttty no' 'stdinnull no' 'sessiontype default' \
        'forkafterauthentication no' 'controlmaster false' 'controlpersist no' \
        'controlpath none' 'forwardx11 no' 'permitlocalcommand no' 'remotecommand none'
    exit
fi
exec /bin/sh -c "$3"
"#;

/// Runs `atp` with these words and with [`SSH`]. The host has the same `atp`.
fn through_ssh(place: &Place, words: &str) -> Answer {
    place.write("bin/ssh", SSH);
    place.mode("bin/ssh", 0o700);
    let others = std::env::var("PATH").expect("a search path");
    let mut command = atp(place, words);
    let program = command.get_program().to_owned();
    command
        .args(["--remote-shell", "posix", "--remote-atp"])
        .arg(program)
        .env("PATH", format!("{}:{others}", place.arg("bin")));
    place.run(&mut command)
}

fn pull(place: &Place) -> Answer {
    if !place.broken {
        place.write("film.mkv", film());
    }
    let source = place.arg("film.mkv");
    through_ssh(place, &format!("pull cinema:{source} inbox --ssh-stdio"))
}

fn bond_pull(place: &Place) -> Answer {
    copy(place);
    let source = place.arg("copy/film.mkv");
    let pin = hex::encode(Sha256::digest(film()));
    let words = format!(
        "bond-pull {source} inbox --donors cinema --transport ssh --listen 127.0.0.1:0 \
         --expect-file-sha256 {pin}"
    );
    through_ssh(place, &words)
}

// ---- Several donors ----

/// A donor gives its copy to a receiver that knows what it has to be.
fn bond_donate(place: &Place) -> Answer {
    place.write("film.mkv", film());
    copy(place);
    let key = format!("--rq-auth-key-hex {}", new_key(place));
    let words = "bond-recv inbox film.mkv --expect-donors 1 --accept-timeout-secs 20";
    let receiver = receiver(place, &format!("{words} {key}")).expect("a receiver");
    let words = format!("bond-donate copy/film.mkv --to {receiver} {key}");
    place.run(&mut atp(place, &words))
}

fn bond_recv(place: &Place) -> Answer {
    bond_donate(place);
    place.service_ends()
}

// ---- Checkpoints ----

const NOBODY: &str = "127.0.0.1:9";
const CERTIFICATE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls/server.crt");
const KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls/server.key");

fn connection(peer: &str) -> String {
    format!("--remote {peer} --server-name localhost --peer-id alice --ca {CERTIFICATE}")
}

fn film_and_spool(place: &Place) -> &'static str {
    place.write("film.mkv", film());
    std::fs::create_dir(place.path("spool")).expect("create the spool");
    place.mode("spool", 0o700);
    "film.mkv --spool-dir spool"
}

fn prepare(place: &Place) -> Answer {
    let words = film_and_spool(place);
    if place.broken {
        place.mode("spool", 0o755);
    }
    place.ask(&format!("{words} {}", connection(NOBODY)))
}

/// What the other three commands need: a prepared checkpoint for this peer.
fn prepared(place: &Place, peer: &str) -> String {
    let words = film_and_spool(place);
    let connection = connection(peer);
    let made = place.first("prepare", &format!("{words} {connection}"));
    let directory = made.field("/checkpoint/directory");
    format!("{directory} {connection}")
}

fn cinema(place: &Place) -> String {
    let words = "recv inbox --once --transport quic";
    let words = format!("{words} --server-cert {CERTIFICATE} --server-key {KEY}");
    receiver(place, &words).expect("a receiver")
}

fn send_checkpoint(place: &Place) -> Answer {
    let words = prepared(place, &cinema(place));
    if place.broken {
        let directory = words.split(' ').next().expect("the checkpoint");
        let film = Path::new(directory).join("payload/film.mkv");
        let mode = |mode| {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&film, permissions).expect("set the mode");
        };
        mode(0o600);
        let mut content = std::fs::read(&film).expect("the retained film");
        content[0] ^= 1;
        std::fs::write(&film, content).expect("alter it");
        mode(0o400);
    }
    place.ask(&words)
}

fn checkpoint_status(place: &Place) -> Answer {
    let words = prepared(place, NOBODY);
    if place.broken {
        place.first("cancel", &words);
    }
    place.ask(&words)
}

fn cancel_checkpoint(place: &Place) -> Answer {
    let words = prepared(place, &cinema(place));
    if place.broken {
        place.first("send", &words);
    }
    place.ask(&words)
}

pub const PROGRAM: &[Row] = &[
    row(
        "send",
        "one byte changes on its way",
        Ask::Steps(send),
        [0, 1],
        "/committed",
        ["true", "-"],
    ),
    row(
        "recv",
        "one byte changes on its way",
        Ask::Steps(recv),
        [0, 1],
        "/committed",
        ["true", "-"],
    ),
    row(
        "serve",
        "there is a file where the folder belongs",
        Ask::Steps(serve),
        [0, 1],
        "/event",
        ["atp_serve_stopped", "-"],
    ),
    row(
        "pull",
        "the file is not there",
        Ask::Steps(pull),
        [0, 1],
        "/committed",
        ["true", "false"],
    ),
    row(
        "rq-keygen",
        "sender and receiver have a key each",
        Ask::Steps(keygen),
        [0, 1],
        "/committed",
        ["true", "-"],
    ),
    row(
        "bond-donate",
        "the copy of the donor has another byte",
        Ask::Steps(bond_donate),
        [0, 1],
        "/committed",
        ["true", "-"],
    ),
    row(
        "bond-recv",
        "the copy of the donor has another byte",
        Ask::Steps(bond_recv),
        [0, 1],
        "/committed",
        ["true", "-"],
    ),
    row(
        "bond-pull",
        "the copy of the donor has another byte",
        Ask::Steps(bond_pull),
        [0, 1],
        "/event",
        ["atp_bond_pull", "atp_bond_pull_preflight_failed"],
    ),
    row(
        "checkpoint prepare",
        "others may read the spool",
        Ask::Steps(prepare),
        [0, 1],
        "/error/code",
        ["-", "private_spool_required"],
    ),
    row(
        "checkpoint send",
        "the retained film has another byte",
        Ask::Steps(send_checkpoint),
        [0, 1],
        "/error/code",
        ["-", "source_changed"],
    ),
    row(
        "checkpoint status",
        "it was cancelled",
        Ask::Steps(checkpoint_status),
        [0, 0],
        "/cancelled",
        ["false", "true"],
    ),
    row(
        "checkpoint cancel",
        "it has arrived already",
        Ask::Steps(cancel_checkpoint),
        [0, 0],
        "/cancelled",
        ["true", "false"],
    ),
];

pub const LOCAL: &[Row] = &local(["local-sync", "local-mirror", "local-recover", "local-watch"]);
