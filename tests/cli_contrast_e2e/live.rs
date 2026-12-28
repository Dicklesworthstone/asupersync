//! `atp live`: a client and a server, each a process of its own.
//!
//! The server knows the certificate of one client. Where a row says nothing else, the broken place
//! has another client, whose certificate comes from the same authority.

use crate::cli_contrast::{Answer, Ask, Place, Row, row};
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::process::Command;

const IDENTITIES: &str = include_str!("../fixtures/atp_native_auth_identities.json");

fn live(place: &Place, words: &str) -> Command {
    let mut command = place.program("atp");
    command.arg("live").args(words.split_whitespace());
    command
}

/// Makes a folder that only its owner may enter, as the server demands.
fn private(place: &Place, name: &str) {
    std::fs::create_dir(place.path(name)).expect("create a folder");
    place.mode(name, 0o700);
}

/// The authority, the server, the client that it knows, the one that it does not, and a film.
fn people(place: &Place) {
    let known: Value = serde_json::from_str(IDENTITIES).expect("the test identities");
    let text = |value: &Value| value.as_str().expect("a PEM text").to_owned();
    place.write("ca.pem", text(&known["ca"]));
    for name in ["server", "allowed", "unlisted"] {
        let identity = &known["identities"][name];
        place.write(&format!("{name}.pem"), text(&identity["certificate"]));
        place.secret(&format!("{name}.key"), &text(&identity["key"]));
    }
    place.write("film.mkv", "the only reel");
}

/// What client and server have in common.
fn settings(place: &Place, name: &str) -> Value {
    json!({
        "schema_version": 1,
        "identity": {
            "certificate": place.arg(&format!("{name}.pem")),
            "private_key": place.arg(&format!("{name}.key")),
        },
        "workers": 1,
        "epoch_bytes": 4096,
        "max_transfer_bytes": 4096,
        "operation_timeout_secs": 30,
    })
}

/// A server at this address, with a new inbox for the client that it knows.
fn server_settings(place: &Place, address: &str, inbox: &str) {
    private(place, inbox);
    let known = std::fs::read(place.path("allowed.pem")).expect("a certificate");
    let known = CertificateDer::from_pem_slice(&known).expect("a certificate");
    let mut server = settings(place, "server");
    server["bind"] = json!(address);
    server["client_ca"] = json!(place.arg("ca.pem"));
    server["clients"] = json!([{
        "certificate_sha256": hex::encode(Sha256::digest(known.as_ref())),
        "directory": place.arg(inbox),
        "max_retained_bytes": 65536,
        "max_retained_entries": 32,
    }]);
    server["max_connections"] = json!(1);
    server["shutdown_grace_secs"] = json!(1);
    place.write("server.json", server.to_string());
}

fn client_settings(place: &Place, name: &str, server: &str) {
    let mut client = settings(place, name);
    client["remote"] = json!(server);
    client["server_name"] = json!("localhost");
    client["server_ca"] = json!(place.arg("ca.pem"));
    place.write("client.json", client.to_string());
}

/// Starts a server with these words and returns its address.
fn server(place: &Place, words: &str) -> String {
    let mut command = live(place, &format!("{words} --config server.json"));
    let address = place.serve(&mut command, "\"address\":\"", &['"']);
    address.expect("a server")
}

/// A server that runs, and a client called `name` that knows its address, which is returned.
fn server_for(place: &Place, name: &str, words: &str) -> String {
    people(place);
    server_settings(place, "127.0.0.1:0", "inbox");
    let address = server(place, words);
    client_settings(place, name, &address);
    address
}

/// The server's next start uses the address that the system gave it, where its client looks.
fn keep_address(place: &Place, address: &str) {
    let settings = std::fs::read_to_string(place.path("server.json")).expect("the settings");
    place.write("server.json", settings.replace("127.0.0.1:0", address));
}

/// A server that runs, and a client: in the broken place the one that the server does not know.
fn server_and_client(place: &Place, words: &str) {
    let name = if place.broken { "unlisted" } else { "allowed" };
    server_for(place, name, words);
}

fn flip_last_byte(place: &Place, name: &str) {
    let mut bytes = std::fs::read(place.path(name)).expect("the file");
    *bytes.last_mut().expect("a byte") ^= 1;
    std::fs::write(place.path(name), bytes).expect("alter the file");
}

// ---- One transfer ----

const FILM: &str = "--config client.json --input film.mkv";
const ONCE: &str = "--config client.json --input film.mkv --attempts 1";
const SESSIONS: &str = "--max-sessions 1 --max-sessions-per-client 1 --max-session-keys 4 \
                        --attempts-per-session 8 --proof-recovery-secs 120";

fn resumable() -> String {
    format!("serve-resumable --allow-status-queries {SESSIONS}")
}

/// All that a server says about one client that sends the film with these words.
fn told_by(place: &Place, serve: &str, send: &str) -> Answer {
    server_and_client(place, serve);
    place.run(&mut live(place, send));
    place.hear("completion\"");
    place.stop_service()
}

fn serve(place: &Place) -> Answer {
    told_by(place, "serve", &format!("send {FILM}"))
}

fn send(place: &Place) -> Answer {
    server_and_client(place, "serve");
    place.ask(FILM)
}

fn serve_resumable(place: &Place) -> Answer {
    told_by(place, &resumable(), &format!("send-resumable {ONCE}"))
}

fn send_resumable(place: &Place) -> Answer {
    server_and_client(place, &resumable());
    place.ask(ONCE)
}

/// This server ends by itself, after its only attempt.
fn receive_resumable(place: &Place) -> Answer {
    let words = "receive-resumable --attempts 1 --proof-recovery-secs 1";
    server_and_client(place, words);
    place.run(&mut live(place, &format!("send-resumable {ONCE}")));
    place.service_ends()
}

fn pull(place: &Place) -> Answer {
    server_and_client(place, "serve-source --input film.mkv");
    private(place, "films");
    let output = place.arg("films/film.mkv");
    place.run(&mut live(
        place,
        &format!("pull --config client.json --output {output}"),
    ))
}

fn serve_source(place: &Place) -> Answer {
    pull(place);
    place.service_ends()
}

fn status(place: &Place) -> Answer {
    server_for(place, "allowed", &resumable());
    let sent = place.first("send-resumable", ONCE);
    place.hear("completion\"");
    let nonce = if place.broken {
        "ab".repeat(32)
    } else {
        sent.field("@send_result/transfer/stream_nonce")
    };
    place.ask(&format!("--config client.json --stream-nonce {nonce}"))
}

// ---- What outlives a process ----

/// Where the server writes down who has sent what.
fn ledger(place: &Place, folder: &str) -> String {
    private(place, folder);
    let path = place.arg(&format!("{folder}/ledger"));
    place.first(
        "init-session-ledger",
        &format!("--path {path} --max-keys 4"),
    );
    format!("serve-durable --recover-committed --session-ledger {path} {SESSIONS}")
}

fn init_ledger(place: &Place) -> Answer {
    private(place, "state");
    if place.broken {
        place.mode("state", 0o755);
    }
    let path = place.arg("state/ledger");
    place.ask(&format!("--path {path} --max-keys 4"))
}

fn serve_durable(place: &Place) -> Answer {
    let words = ledger(place, "state");
    told_by(place, &words, &format!("send-resumable {ONCE}"))
}

fn inspect_ledger(place: &Place) -> Answer {
    let words = ledger(place, "state");
    server_for(place, "allowed", &words);
    place.first("send-resumable", ONCE);
    place.hear("completion\"");
    place.stop_service();
    if place.broken {
        flip_last_byte(place, "state/ledger");
    }
    place.ask(&format!("--path {}", place.arg("state/ledger")))
}

fn catalog(place: &Place) -> String {
    let path = place.arg("state/catalog");
    format!("--path {path} --max-keys 4 --max-total-journal-bytes 262144")
}

fn init_catalog(place: &Place) -> Answer {
    private(place, "state");
    if place.broken {
        place.mode("state", 0o755);
    }
    place.ask(&catalog(place))
}

fn serve_journaled(place: &Place) -> Answer {
    private(place, "state");
    place.first("init-receiver-catalog", &catalog(place));
    let path = place.arg("state/catalog");
    let words = format!(
        "serve-journaled --catalog {path} --journal-snapshots 16 --journal-bytes 65536 {SESSIONS}"
    );
    told_by(place, &words, &format!("send-resumable {ONCE}"))
}

/// The files of a server for one client that writes its state down.
fn received(place: &Place) -> String {
    let [journal, data] = ["state/journal", "inbox/film.mkv"].map(|name| place.arg(name));
    format!("--journal {journal} --data {data} --proof-recovery-secs 1")
}

fn receive_journaled(place: &Place, attempts: u32) -> String {
    private(place, "state");
    let files = received(place);
    let limits = "--max-snapshots 16 --max-journal-bytes 65536";
    format!("receive-journaled {files} --attempts {attempts} {limits}")
}

fn receive_once(place: &Place) -> Answer {
    let words = receive_journaled(place, 1);
    server_and_client(place, &words);
    place.run(&mut live(place, &format!("send-resumable {ONCE}")));
    place.service_ends()
}

fn resume_receiver(place: &Place) -> Answer {
    let words = receive_journaled(place, 8);
    let address = server_for(place, "allowed", &words);
    place.first("send-resumable", ONCE);
    place.service_ends();
    keep_address(place, &address);
    if place.broken {
        flip_last_byte(place, "inbox/film.mkv");
    }
    place.ask(&format!("--config server.json {}", received(place)))
}

fn sent(place: &Place, attempts: u32) -> String {
    private(place, "sent");
    let journal = place.arg("sent/journal");
    format!("{FILM} --journal {journal} --attempts {attempts} --max-snapshots 16")
}

fn send_journaled(place: &Place) -> Answer {
    server_and_client(place, &resumable());
    place.ask(&sent(place, 1))
}

fn resume_journaled(place: &Place) -> Answer {
    server_for(place, "allowed", &resumable());
    place.first("send-journaled", &sent(place, 2));
    place.hear("completion\"");
    if place.broken {
        flip_last_byte(place, "film.mkv");
    }
    place.ask(&format!("{FILM} --journal {}", place.arg("sent/journal")))
}

fn checkpoint(place: &Place) -> String {
    format!("--checkpoint {}", place.arg("sent/checkpoint"))
}

fn send_checkpointed(place: &Place) -> Answer {
    server_and_client(place, &resumable());
    private(place, "sent");
    place.ask(&format!("{ONCE} {}", checkpoint(place)))
}

/// The server starts again at the same address. In the broken place it is one that has never had
/// the film.
fn recover_proof(place: &Place) -> Answer {
    let words = ledger(place, "state");
    people(place);
    server_settings(place, "127.0.0.1:0", "inbox");
    let address = server(place, &words);
    client_settings(place, "allowed", &address);
    private(place, "sent");
    place.first(
        "send-checkpointed",
        &format!("{ONCE} {}", checkpoint(place)),
    );
    place.stop_service();
    let words = if place.broken {
        server_settings(place, &address, "other-inbox");
        ledger(place, "other-state")
    } else {
        keep_address(place, &address);
        words
    };
    server(place, &words);
    let checkpoint = checkpoint(place);
    place.ask(&format!("--config client.json --attempts 1 {checkpoint}"))
}

const STRANGER: &str = "the server does not know the client";

/// A row about a transfer that the server refuses to a stranger.
const fn transfer(
    command: &'static str,
    steps: fn(&Place) -> Answer,
    exits: [i32; 2],
    field: &'static str,
    says: [&'static str; 2],
) -> Row {
    row(command, STRANGER, Ask::Steps(steps), exits, field, says)
}

/// A server that goes on after it has refused a stranger, and ends well when it is told to.
const fn service(command: &'static str, steps: fn(&Place) -> Answer, field: &'static str) -> Row {
    transfer(command, steps, [0, 0], field, ["complete", "tls_failed"])
}

/// A sender that says whether the server has confirmed the film.
const fn sender(command: &'static str, steps: fn(&Place) -> Answer) -> Row {
    let field = "@send_result/final_proof_direction";
    transfer(command, steps, [0, 1], field, ["received", "not_received"])
}

pub const LIVE: &[Row] = &[
    service("live serve", serve, "@completion/transfer/status"),
    service(
        "live serve-resumable",
        serve_resumable,
        "@resume_completion/transfer/status",
    ),
    service(
        "live serve-durable",
        serve_durable,
        "@resume_completion/transfer/status",
    ),
    service(
        "live serve-journaled",
        serve_journaled,
        "@journal_completion/transfer/status",
    ),
    transfer(
        "live send",
        send,
        [0, 1],
        "@send_result/transfer/status",
        ["complete", "*"],
    ),
    sender("live send-resumable", send_resumable),
    sender("live send-journaled", send_journaled),
    sender("live send-checkpointed", send_checkpointed),
    transfer(
        "live receive-resumable",
        receive_resumable,
        [0, 1],
        "@receive_result/publication/state",
        ["durable", "staged"],
    ),
    transfer(
        "live receive-journaled",
        receive_once,
        [0, 1],
        "@receive_result/proof_write_confirmed",
        ["true", "false"],
    ),
    transfer(
        "live pull",
        pull,
        [0, 1],
        "@pull_result/succeeded",
        ["true", "false"],
    ),
    transfer(
        "live serve-source",
        serve_source,
        [0, 1],
        "@source_result/succeeded",
        ["true", "false"],
    ),
    row(
        "live status",
        "nobody has used this nonce",
        Ask::Steps(status),
        [0, 0],
        "@status_result/observation/state",
        ["idle", "unknown"],
    ),
    row(
        "live resume-receiver",
        "the received film has another byte",
        Ask::Steps(resume_receiver),
        [0, 1],
        "@receive_result/checkpoint/phase",
        ["committed", "-"],
    ),
    row(
        "live resume-journaled",
        "the film has another byte than before",
        Ask::Steps(resume_journaled),
        [0, 1],
        "@send_result/transfer/status",
        ["complete", "preparation_refused"],
    ),
    row(
        "live recover-proof",
        "the server has never had the film",
        Ask::Steps(recover_proof),
        [0, 1],
        "@send_result/transfer/status",
        ["complete", "continuity_refused"],
    ),
    row(
        "live init-session-ledger",
        "others may enter the folder",
        Ask::Steps(init_ledger),
        [0, 1],
        "@session_ledger_initialized/maximum_keys",
        ["4", "-"],
    ),
    row(
        "live inspect-session-ledger",
        "the last byte of the ledger is another one",
        Ask::Steps(inspect_ledger),
        [0, 1],
        "@session_record/state",
        ["committed", "-"],
    ),
    row(
        "live init-receiver-catalog",
        "others may enter the folder",
        Ask::Steps(init_catalog),
        [0, 1],
        "@receiver_catalog_initialized/maximum_keys",
        ["4", "-"],
    ),
];
