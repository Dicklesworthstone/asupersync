//! The commands of `asupersync atp` that are a service or ask one.
//!
//! The discovery and the transfer service have no command of their own: they run in the test.

use crate::GAP;
use crate::cli_contrast::{Answer, Ask, Place, Row, known_gap, row};
use asupersync::atp::discovery_service::{
    AtpDiscoveryClient, AtpDiscoveryService, DiscoveryPeerAccount, DiscoveryRequest,
    DiscoveryResponse, DiscoveryServiceConfig,
};
use asupersync::atp::transfer_service::{
    AtpTransferClient, AtpTransferService, CallerCredential, ControlRequest,
    StageInboxEntryRequest, StartTransferRequest, TransferServiceConfig,
};
use serde_json::json;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TOKENS: [(&str, &str); 2] = [("alice", "the-token-of-alice"), ("bob", "the-token-of-bob")];

fn token(peer: &str) -> &'static str {
    let known = TOKENS.iter().find(|(known, _)| *known == peer);
    known.expect("Alice or Bob").1
}

/// What Alice and Bob need to be known to a service, and the secret that only they share.
fn people(place: &Place) {
    let accounts = TOKENS.map(|(peer, token)| {
        place.secret(&format!("{peer}.token"), token);
        json!({"peer_id": peer, "auth_token": token})
    });
    place.secret("accounts.json", &json!(accounts).to_string());
    place.secret("shared.secret", "only Alice and Bob know this sentence");
}

/// A command of another group than that of the row.
fn atp(place: &Place, words: &str) -> Command {
    let mut command = place.program("asupersync");
    command.args(["--format", "json", "atp"]);
    command.args(words.split_whitespace());
    command
}

/// All that a service said until it was told to end, or why it did not start.
pub fn until_stopped(place: &Place, started: Result<String, Answer>) -> Answer {
    started.map_or_else(|refused| refused, |_| place.stop_service())
}

// ---- Relay and mailbox ----

fn start_relay(place: &Place, more: &str) -> Result<String, Answer> {
    let words = "relay serve --data-dir relay --accounts accounts.json";
    let mut command = atp(place, &format!("{words} {more}"));
    place.serve(&mut command, "\"listen_addr\":\"", &['"'])
}

fn relay(place: &Place) -> String {
    people(place);
    start_relay(place, "").expect("a relay")
}

fn relay_serve(place: &Place) -> Answer {
    people(place);
    if place.broken {
        place.mode("accounts.json", 0o644);
    }
    until_stopped(place, start_relay(place, ""))
}

fn as_peer(service: &str, peer: &str) -> String {
    format!("--service {service} --peer {peer} --auth-token-file {peer}.token --timeout-ms 20000")
}

fn negotiate(place: &Place) -> Answer {
    people(place);
    let profile = if place.broken {
        "relay"
    } else {
        "relay-mailbox"
    };
    let relay = start_relay(place, &format!("--profile {profile}")).expect("a relay");
    place.ask(&format!("{} --mode mailbox", as_peer(&relay, "alice")))
}

const LETTER: &str = "--recipient bob --source letter.txt --secret-file shared.secret \
                      --state-dir alice";

/// Alice leaves a letter for Bob.
fn deposit(place: &Place, relay: &str, more: &str) -> Answer {
    place.write("letter.txt", "Dear Bob");
    let words = format!("{} {LETTER} {more}", as_peer(relay, "alice"));
    place.first("send", &words)
}

/// How Bob fetches the letter.
fn fetch(relay: &str, letter: &Answer) -> String {
    let id = letter.field("/transfer_id");
    let bob = as_peer(relay, "bob");
    format!("{bob} --transfer-id {id} --dest inbox --secret-file shared.secret --state-dir bob")
}

fn send_letter(place: &Place) -> Answer {
    let relay = relay(place);
    place.write("letter.txt", "Dear Bob");
    if place.broken {
        place.secret("shared.secret", "guessed");
    }
    place.ask(&format!("{} {LETTER}", as_peer(&relay, "alice")))
}

fn list_letters(place: &Place) -> Answer {
    let relay = relay(place);
    if !place.broken {
        deposit(place, &relay, "");
    }
    place.ask(&as_peer(&relay, "bob"))
}

fn fetch_letter(place: &Place) -> Answer {
    let relay = relay(place);
    let letter = deposit(place, &relay, "");
    if place.broken {
        place.secret("shared.secret", "Bob remembers another sentence than Alice");
    }
    place.ask(&fetch(&relay, &letter))
}

fn cancel_letter(place: &Place) -> Answer {
    let relay = relay(place);
    let letter = deposit(place, &relay, "");
    if place.broken {
        place.first("recv", &fetch(&relay, &letter));
    }
    let id = letter.field("/transfer_id");
    place.ask(&format!("{} --transfer-id {id}", as_peer(&relay, "alice")))
}

/// The relay starts again and finds half of a record.
fn relay_status(place: &Place) -> Answer {
    let first = relay(place);
    deposit(place, &first, "");
    place.stop_service();
    if place.broken {
        let transfers = std::fs::read_dir(place.path("relay/transfers"));
        for transfer in transfers.expect("the transfers of the relay") {
            let record = transfer.expect("a transfer").path().join("record.json");
            let content = std::fs::read(&record).expect("its record");
            std::fs::write(&record, &content[..content.len() / 2]).expect("cut it");
        }
    }
    let relay = start_relay(place, "").expect("the relay again");
    place.ask(&as_peer(&relay, "alice"))
}

/// Nobody asks the relay while the letter expires, so this command is the first to notice.
fn relay_cleanup(place: &Place) -> Answer {
    let relay = relay(place);
    if place.broken {
        let letter = deposit(place, &relay, "--ttl-ms 3000");
        let expires = letter.field("/expires_at_unix_ms").parse();
        let expires = UNIX_EPOCH + Duration::from_millis(expires.expect("a time"));
        while SystemTime::now() <= expires {
            std::thread::sleep(Duration::from_millis(20));
        }
    } else {
        deposit(place, &relay, "");
    }
    place.ask(&as_peer(&relay, "alice"))
}

/// What a relay and a mailbox have in common.
const fn post(commands: [&'static str; 6]) -> [Row; 6] {
    let [send, list, recv, cancel, status, cleanup] = commands;
    [
        row(
            send,
            "the secret is too short",
            Ask::Steps(send_letter),
            [0, 1],
            "!/type",
            ["-", "atp_weak_secret"],
        ),
        row(
            list,
            "nobody has sent anything",
            Ask::Steps(list_letters),
            [0, 0],
            "/0/stage",
            ["intermediary_accepted", "-"],
        ),
        row(
            recv,
            "the recipient has another secret than the sender",
            Ask::Steps(fetch_letter),
            [0, 2],
            "!/type",
            ["-", "atp_integrity_failed"],
        ),
        row(
            cancel,
            "the recipient has it already",
            Ask::Steps(cancel_letter),
            [0, 1],
            "!/type",
            ["-", "atp_wrong_stage"],
        ),
        row(
            status,
            "half of a record is missing",
            Ask::Steps(relay_status),
            [0, 0],
            "/damaged_transfers/0",
            ["-", "*"],
        ),
        row(
            cleanup,
            "a letter has expired",
            Ask::Steps(relay_cleanup),
            [0, 0],
            "/expired_cleaned",
            ["0", "1"],
        ),
    ]
}

pub const RELAY: &[Row] = &post([
    "atp relay send",
    "atp relay list",
    "atp relay recv",
    "atp relay cancel",
    "atp relay status",
    "atp relay cleanup",
]);

pub const MAILBOX: &[Row] = &post([
    "atp mailbox send",
    "atp mailbox list",
    "atp mailbox recv",
    "atp mailbox cancel",
    "atp mailbox status",
    "atp mailbox cleanup",
]);

// ---- Swarm ----

const FILM: &str = "--source film.mkv --sender alice --recipient bob --secret-file shared.secret \
                    --out film.dataset";
const DONOR: &str = "--listen 127.0.0.1:0 --dataset film.dataset --accounts accounts.json";

/// The sealed film, and the name of its transfer.
fn sealed(place: &Place) -> String {
    people(place);
    place.write("film.mkv", "a short film");
    place.first("seal", FILM).field("/transfer_id")
}

fn seal(place: &Place) {
    people(place);
    place.write("film.mkv", "a short film");
    if place.broken {
        place.secret("shared.secret", "guessed");
    }
}

fn start_donor(place: &Place) -> Result<String, Answer> {
    let mut command = atp(place, &format!("swarm donor {DONOR}"));
    place.serve(&mut command, "\"listen_addr\":\"", &['"'])
}

fn change_dataset(place: &Place, change: fn(&mut Vec<u8>)) {
    if place.broken {
        let mut dataset = std::fs::read(place.path("film.dataset")).expect("the data set");
        change(&mut dataset);
        place.write("film.dataset", dataset);
    }
}

fn donor(place: &Place) -> Answer {
    sealed(place);
    change_dataset(place, |dataset| dataset.truncate(dataset.len() - 1));
    until_stopped(place, start_donor(place))
}

fn swarm_get(place: &Place) -> Answer {
    let id = sealed(place);
    // The last byte is one of the film.
    change_dataset(place, |dataset| *dataset.last_mut().expect("a byte") ^= 1);
    let donor = start_donor(place).expect("a donor");
    place.ask(&format!(
        "--donor {donor} --peer bob --auth-token-file bob.token --secret-file shared.secret \
         --transfer-id {id} --dest inbox --state-dir bob --timeout-ms 20000"
    ))
}

// ---- A direct transfer ----

fn start_serve(place: &Place) -> Result<String, Answer> {
    let mut command = atp(place, "serve --listen 127.0.0.1:0 --data-dir served");
    place.serve(&mut command, "\"listen_address\":\"", &['"'])
}

fn serve(place: &Place) -> Answer {
    if place.broken {
        place.write("served/inbox", "a file where the folder belongs");
    }
    until_stopped(place, start_serve(place))
}

/// Stands between a sender and `service`. If `altering`, one byte of the file becomes another one
/// on its way. The file consists of `~`.
pub fn on_the_way(service: String, altering: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let address = listener.local_addr().expect("its address").to_string();
    std::thread::spawn(move || -> std::io::Result<()> {
        let (mut sender, _) = listener.accept()?;
        let mut receiver = TcpStream::connect(service)?;
        let (mut answers, mut back) = (receiver.try_clone()?, sender.try_clone()?);
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut answers, &mut back);
            back.shutdown(Shutdown::Write)
        });
        let mut altering = altering;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = sender.read(&mut buffer)?;
            if read == 0 {
                return receiver.shutdown(Shutdown::Write);
            }
            let bytes = &mut buffer[..read];
            let in_the_file = bytes.windows(16).position(|run| run == [b'~'; 16]);
            if altering && let Some(at) = in_the_file {
                bytes[at] ^= 1;
                altering = false;
            }
            receiver.write_all(bytes)?;
        }
    });
    address
}

fn send(place: &Place) -> Answer {
    place.write("film.mkv", "~".repeat(64 * 1024));
    let service = start_serve(place).expect("a receiver");
    let service = on_the_way(service, place.broken);
    place.ask(&format!("film.mkv {service}"))
}

const BENCH: &str = "throughput --duration 5 --iterations 1 --concurrency 1 --transfer-size 4096 \
                     --output-dir reports";

fn bench(place: &Place) -> Answer {
    let service = start_serve(place).expect("a receiver");
    if place.broken {
        place.stop_service();
    }
    place.ask(&format!(
        "{BENCH} --target {service} --verify-dir served/inbox"
    ))
}

/// Only with a folder to look into can the command see what has arrived.
fn unseen_bench(place: &Place) -> Answer {
    let service = start_serve(place).expect("a receiver");
    let look = if place.broken {
        ""
    } else {
        "--verify-dir served/inbox"
    };
    place.ask(&format!("{BENCH} --target {service} {look}"))
}

// ---- Discovery ----

/// A discovery service that belongs to Alice and knows Bob.
fn discovery(place: &Place) -> (AtpDiscoveryService, String) {
    people(place);
    let [alice, bob] = TOKENS.map(|(peer, token)| {
        let key = format!("the public key of {peer}, long enough to be one");
        DiscoveryPeerAccount::from_public_material(peer, key.as_bytes(), token, peer == "alice")
            .expect("an account")
    });
    let folder = place.path("discovery");
    let mut config = DiscoveryServiceConfig::loopback_with_owner(folder, alice);
    config.add_account(bob);
    let service = AtpDiscoveryService::start(config).expect("a discovery service");
    let address = service.addr().to_string();
    (service, address)
}

fn as_caller(service: &str, peer: &str) -> String {
    format!("--service {service} --caller {peer} --auth-token-file {peer}.token")
}

/// Alice's invitation for Bob: its session, its token and the phrase.
fn invitation(place: &Place, service: &str) -> [String; 3] {
    let request = DiscoveryRequest::PairInitiate {
        peer_hint: Some("bob".to_owned()),
        confirmation_method: "visual".to_owned(),
        timeout_seconds: 300,
    };
    let alice = AtpDiscoveryClient::new(service, "alice", token("alice"));
    let answer = alice.call(&request).expect("an invitation");
    let DiscoveryResponse::PairInitiated {
        session_id,
        pairing_token,
        confirmation_phrase,
        ..
    } = answer
    else {
        panic!("not an invitation: {answer:?}");
    };
    place.hide(&confirmation_phrase);
    [session_id, pairing_token, confirmation_phrase]
}

/// Bob accepts an invitation. Returns its session.
fn paired(place: &Place, service: &str) -> String {
    let [session, pairing_token, confirmation_phrase] = invitation(place, service);
    let request = DiscoveryRequest::PairConfirm {
        pairing_token,
        confirmation_phrase,
        display_name: None,
    };
    let bob = AtpDiscoveryClient::new(service, "bob", token("bob"));
    bob.call(&request).expect("the confirmation");
    session
}

fn pair_initiate(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    let caller = if place.broken { "bob" } else { "alice" };
    let answer = place.ask(&format!("--peer-hint bob {}", as_caller(&address, caller)));
    place.hide(&answer.field("/confirmation_phrase"));
    answer
}

fn pair_confirm(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    let [_, pairing_token, phrase] = invitation(place, &address);
    // One word is missing.
    let heard = phrase.rsplit_once(' ').map_or("", |(heard, _)| heard);
    let said = if place.broken { heard } else { &phrase };
    let caller = as_caller(&address, "bob");
    let words: Vec<&str> = [&*pairing_token, said]
        .into_iter()
        .chain(caller.split(' '))
        .collect();
    place.hide(heard);
    place.run(&mut place.command(&words))
}

fn pair_cancel(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    let session = if place.broken {
        paired(place, &address)
    } else {
        let [session, ..] = invitation(place, &address);
        session
    };
    place.ask(&format!("{session} {}", as_caller(&address, "alice")))
}

fn pair_list(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    if place.broken {
        invitation(place, &address);
    } else {
        paired(place, &address);
    }
    place.ask(&as_caller(&address, "alice"))
}

fn share(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    if !place.broken {
        place.write("film.mkv", "a short film");
    }
    place.ask(&format!("film.mkv {}", as_caller(&address, "alice")))
}

fn get(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    paired(place, &address);
    place.write("film.mkv", "a short film");
    let words = format!("film.mkv {}", as_caller(&address, "alice"));
    let code = place.first("share", &words).field("/share_code");
    if place.broken {
        place.write("film.mkv", "a Short film");
    }
    let bob = as_caller(&address, "bob");
    place.ask(&format!(
        "{code} inbox --policy allow-listed --accept {bob}"
    ))
}

fn seed(place: &Place) -> Answer {
    let (_service, address) = discovery(place);
    place.plant("film.mkv", "a short film", "a film that is too long");
    let alice = as_caller(&address, "alice");
    place.ask(&format!("film.mkv --max-size 12 {alice}"))
}

// ---- Transfers and inbox ----

/// A transfer service. Alice may read and write in the folder of the run.
fn transfers(place: &Place, name: &str) -> AtpTransferService {
    let [alice, bob] = TOKENS.map(|(peer, token)| {
        CallerCredential::standard(peer, token)
            .with_source_root(place.dir())
            .with_destination_root(place.dir())
    });
    let mut config = TransferServiceConfig::loopback_with_caller(place.path(name), alice);
    config.add_caller(bob);
    AtpTransferService::start(config).expect("a transfer service")
}

fn as_alice(service: &AtpTransferService) -> AtpTransferClient {
    AtpTransferClient::new(service.control_addr().to_string(), "alice", token("alice"))
}

fn words_of(service: &AtpTransferService, peer: &str) -> String {
    as_caller(&service.control_addr().to_string(), peer)
}

/// The inbox of Alice, with a letter in it.
fn inbox(place: &Place) -> AtpTransferService {
    people(place);
    place.write("letter.txt", "Dear Alice");
    let service = transfers(place, "service");
    let letter = StageInboxEntryRequest {
        transfer_id: "letter-1".to_owned(),
        recipient: "alice".to_owned(),
        source_peer: "bob".to_owned(),
        file_name: "letter.txt".to_owned(),
        source_path: place.path("letter.txt"),
        expires_at_epoch_secs: None,
    };
    let staged = as_alice(&service).call("stage", &ControlRequest::StageInboxEntry(letter));
    staged.expect("a letter in the inbox");
    service
}

fn inbox_list(place: &Place) -> Answer {
    let service = inbox(place);
    let caller = if place.broken { "bob" } else { "alice" };
    place.ask(&words_of(&service, caller))
}

fn inbox_accept(place: &Place) -> Answer {
    let service = inbox(place);
    if place.broken {
        place.write("service/inbox/staged/letter-1/letter.txt", "Dear Alicf");
    }
    place.ask(&format!("letter-1 {}", words_of(&service, "alice")))
}

fn inbox_reject(place: &Place) -> Answer {
    let service = inbox(place);
    if place.broken {
        let request = ControlRequest::InboxAccept {
            transfer_id: "letter-1".to_owned(),
            destination: None,
        };
        let accepted = as_alice(&service).call("accept", &request);
        accepted.expect("an accepted letter");
    }
    place.ask(&format!("letter-1 {}", words_of(&service, "alice")))
}

fn inbox_clear(place: &Place) -> Answer {
    let service = inbox(place);
    if !place.broken {
        let request = ControlRequest::InboxReject {
            transfer_id: "letter-1".to_owned(),
            reason: None,
        };
        let rejected = as_alice(&service).call("reject", &request);
        rejected.expect("a rejected letter");
    }
    place.ask(&words_of(&service, "alice"))
}

/// Alice sends a film of four chunks from one service to another, as far as `chunks`.
fn film(place: &Place, chunks: Option<u64>) -> [AtpTransferService; 2] {
    people(place);
    place.write("film.mkv", "~".repeat(64 * 1024));
    let [sender, receiver] = ["sender", "receiver"].map(|name| transfers(place, name));
    let request = StartTransferRequest {
        transfer_id: "film-1".to_owned(),
        recipient: "alice".to_owned(),
        source_path: place.path("film.mkv"),
        remote_data_addr: receiver.data_addr().to_string(),
        chunk_size: Some(16 * 1024),
        expires_at_epoch_secs: None,
        stop_after_chunks: chunks,
    };
    let started = as_alice(&sender).call("start", &ControlRequest::StartTransfer(request));
    started.expect("a transfer");
    [sender, receiver]
}

fn resume(place: &Place) -> Answer {
    let [sender, _receiver] = film(place, Some(1));
    if place.broken {
        place.write("film.mkv", "!".repeat(64 * 1024));
    }
    place.ask(&format!("film-1 {}", words_of(&sender, "alice")))
}

fn cancel(place: &Place) -> Answer {
    let [sender, _receiver] = film(place, if place.broken { None } else { Some(1) });
    place.ask(&format!("film-1 {}", words_of(&sender, "alice")))
}

fn transfer_status(place: &Place) -> Answer {
    let [sender, _receiver] = film(place, if place.broken { Some(1) } else { None });
    place.ask(&format!("film-1 {}", words_of(&sender, "alice")))
}

pub const SERVICES: &[Row] = &[
    row(
        "atp relay serve",
        "every user of the machine can read the tokens",
        Ask::Steps(relay_serve),
        [143, 1],
        "/status",
        ["listening", "-"],
    ),
    row(
        "atp relay negotiate",
        "the service has no mailbox",
        Ask::Steps(negotiate),
        [0, 1],
        "!/type",
        ["-", "atp_unsupported_combination"],
    ),
    row(
        "atp swarm seal",
        "the secret is too short",
        Ask::Files(seal, FILM),
        [0, 1],
        "!/type",
        ["-", "atp_weak_secret"],
    ),
    row(
        "atp swarm donor",
        "the last byte of the data set is missing",
        Ask::Steps(donor),
        [143, 1],
        "/status",
        ["listening", "-"],
    ),
    row(
        "atp swarm get",
        "the donor has another film",
        Ask::Steps(swarm_get),
        [0, 2],
        "!/type",
        ["-", "atp_integrity_failed"],
    ),
    row(
        "atp serve",
        "a file is where the received files belong",
        Ask::Steps(serve),
        [0, 2],
        "/1/message",
        ["stopped", "-"],
    ),
    row(
        "atp send",
        "one byte becomes another one on its way",
        Ask::Steps(send),
        [0, 1],
        "!/type",
        ["-", "atp_send_failed"],
    ),
    row(
        "atp bench",
        "the receiver is gone",
        Ask::Steps(bench),
        [0, 2],
        "!/type",
        ["-", "atp_bench_endpoint_unreachable"],
    ),
    row(
        "atp pair initiate",
        "the service belongs to somebody else",
        Ask::Steps(pair_initiate),
        [0, 1],
        "!/type",
        ["-", "atp_discovery_forbidden"],
    ),
    row(
        "atp pair confirm",
        "a word of the phrase is missing",
        Ask::Steps(pair_confirm),
        [0, 1],
        "!/type",
        ["-", "atp_pair_confirmation_mismatch"],
    ),
    row(
        "atp pair cancel",
        "the peer has already confirmed",
        Ask::Steps(pair_cancel),
        [0, 1],
        "!/type",
        ["-", "atp_discovery_invalid_state"],
    ),
    row(
        "atp pair list",
        "the peer has not confirmed",
        Ask::Steps(pair_list),
        [0, 0],
        "/accepted_peers/0/display_name",
        ["bob", "-"],
    ),
    row(
        "atp share",
        "the file is gone",
        Ask::Steps(share),
        [0, 1],
        "!/type",
        ["-", "file_not_found"],
    ),
    row(
        "atp get",
        "one letter of the file has changed since it was shared",
        Ask::Steps(get),
        [0, 1],
        "!/type",
        ["-", "atp_integrity_failed"],
    ),
    row(
        "atp seed",
        "the file is larger than allowed",
        Ask::Steps(seed),
        [0, 1],
        "!/type",
        ["-", "size_limit_exceeded"],
    ),
    row(
        "atp inbox list",
        "the inbox belongs to somebody else",
        Ask::Steps(inbox_list),
        [0, 0],
        "/visibility_state",
        ["populated", "hidden"],
    ),
    row(
        "atp inbox accept",
        "one letter of the staged file is another one",
        Ask::Steps(inbox_accept),
        [0, 2],
        "!/type",
        ["-", "atp_integrity_failed"],
    ),
    row(
        "atp inbox reject",
        "the file has been accepted",
        Ask::Steps(inbox_reject),
        [0, 1],
        "!/type",
        ["-", "atp_invalid_state_transition"],
    ),
    row(
        "atp inbox clear",
        "the file still waits for an answer",
        Ask::Steps(inbox_clear),
        [0, 0],
        "/cleared_count",
        ["1", "0"],
    ),
    row(
        "atp resume",
        "the file has changed since the transfer began",
        Ask::Steps(resume),
        [0, 2],
        "!/type",
        ["-", "atp_integrity_failed"],
    ),
    row(
        "atp cancel",
        "the file has arrived",
        Ask::Steps(cancel),
        [0, 0],
        "/final_outcome",
        ["cancelled_before_publication", "published_before_cancel"],
    ),
    row(
        "atp transfer-status",
        "the transfer stopped after a quarter",
        Ask::Steps(transfer_status),
        [0, 0],
        "/transfers/0/stage",
        ["published", "checkpointed"],
    ),
];

/// The command counts what it has not read as verified.
pub const GAPS: &[Row] = &[known_gap(
    GAP,
    row(
        "atp bench",
        "nobody can look at what has arrived",
        Ask::Steps(unseen_bench),
        [0, 0],
        "/destination_hashes_verified",
        ["1", "0"],
    ),
)];
