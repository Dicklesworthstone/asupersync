use super::*;
use std::collections::VecDeque;
use std::net::TcpStream;
use std::sync::Barrier;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(30);
const KIB: usize = 1024;

/// Content in which no two pieces are the same.
fn content(len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| (at / KIB) as u8 ^ (at % 251) as u8)
        .collect()
}

fn sha256(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

fn secret(label: &str) -> String {
    format!("the secret of {label}")
}

/// Alice and Bob have directories of their own. The operator is an administrator, and the clerk may
/// only look at the inbox. What goes to Carol goes under Alice's account, whoever sends it.
fn callers(dir: &Path) -> Vec<CallerCredential> {
    let standard = |label: &str| {
        CallerCredential::standard(label, secret(label))
            .with_source_root(dir.join(label).join("out"))
            .with_destination_root(dir.join(label).join("in"))
    };
    let some = |label: &str, scopes: &[CallerScope]| {
        CallerCredential::with_scopes(label, secret(label), scopes.iter().copied())
    };
    vec![
        standard("alice"),
        standard("bob"),
        some("operator", &[CallerScope::Admin]),
        some("clerk", &[CallerScope::InboxRead]),
        some("homeless", &[CallerScope::TransferOwner]),
    ]
}

fn config(dir: &Path, name: &str) -> TransferServiceConfig {
    let mut callers = callers(dir).into_iter();
    let first = callers.next().expect("a caller");
    let mut config = TransferServiceConfig::loopback_with_caller(dir.join(name), first);
    for caller in callers {
        config.add_caller(caller);
    }
    let alice = account("alice", secret("alice"));
    config.accounts_at_peers.insert("carol".to_owned(), alice);
    config
}

fn account(caller_id: &str, secret: String) -> AccountAtPeer {
    AccountAtPeer {
        caller_id: caller_id.to_owned(),
        secret,
    }
}

fn client(addr: SocketAddr, label: &str) -> AtpTransferClient {
    AtpTransferClient::new(addr.to_string(), label, secret(label)).with_timeout(TIMEOUT)
}

/// A service that sends and one that receives.
struct Pair {
    dir: tempfile::TempDir,
    sender: AtpTransferService,
    receiver: AtpTransferService,
}

impl Pair {
    fn new() -> Self {
        Self::in_dir(directory(), false)
    }

    fn in_dir(dir: tempfile::TempDir, staged_inbox: bool) -> Self {
        let mut receiving = config(dir.path(), "receiver");
        receiving.staged_inbox = staged_inbox;
        let start = |config| AtpTransferService::start(config).expect("start");
        Self {
            sender: start(config(dir.path(), "sender")),
            receiver: start(receiving),
            dir,
        }
    }

    fn restarted(self, staged_inbox: bool) -> Self {
        let Self {
            dir,
            sender,
            receiver,
        } = self;
        sender.shutdown();
        receiver.shutdown();
        Self::in_dir(dir, staged_inbox)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir.path().join("alice/out").join(name);
        fs::write(&path, content).expect("write");
        path
    }

    fn start_request(&self, transfer_id: &str, source_path: &Path) -> StartTransferRequest {
        start_request(transfer_id, source_path, self.receiver.data_addr())
    }

    fn call(
        &self,
        transaction_id: &str,
        request: &ControlRequest,
    ) -> Result<ControlResponse, TransferServiceError> {
        client(self.sender.control_addr(), "alice").call(transaction_id, request)
    }

    fn start(
        &self,
        transaction_id: &str,
        request: StartTransferRequest,
    ) -> Result<TransferOperationResponse, TransferServiceError> {
        let answer = self.call(transaction_id, &ControlRequest::StartTransfer(request));
        answer.map(operation)
    }

    fn resume(
        &self,
        transaction_id: &str,
        transfer_id: &str,
        force: bool,
    ) -> Result<TransferOperationResponse, TransferServiceError> {
        let request = ControlRequest::Resume {
            transfer_id: transfer_id.to_owned(),
            force,
            verbose: false,
            remote_data_addr: Some(self.receiver.data_addr().to_string()),
        };
        self.call(transaction_id, &request).map(operation)
    }

    fn sent(&self, transfer_id: &str) -> TransferRecord {
        self.sender.inspect_transfer(transfer_id).expect("sent")
    }

    fn received(&self, transfer_id: &str) -> TransferRecord {
        let received = self.receiver.inspect_transfer(transfer_id);
        received.expect("received")
    }

    fn staging(&self, transfer_id: &str) -> PathBuf {
        let staging = self.dir.path().join("receiver").join(STAGING);
        staging.join(format!("{transfer_id}.part"))
    }

    /// A connection to the data plane of the receiver that is driven by hand.
    fn data_session(&self, label: &str) -> BlockingSession {
        let target = ServiceTarget {
            service: DATA_SERVICE,
            ..client(self.receiver.data_addr(), label).target
        };
        BlockingSession::open(&target, TIMEOUT).expect("a session")
    }
}

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    for below in ["alice/out", "alice/in", "bob/out", "bob/in"] {
        fs::create_dir_all(dir.path().join(below)).expect("create");
    }
    dir
}

fn start_request(transfer_id: &str, source_path: &Path, to: SocketAddr) -> StartTransferRequest {
    StartTransferRequest {
        transfer_id: transfer_id.to_owned(),
        recipient: "bob".to_owned(),
        source_path: source_path.to_owned(),
        remote_data_addr: to.to_string(),
        chunk_size: Some(16 * KIB),
        expires_at_epoch_secs: None,
        stop_after_chunks: None,
    }
}

fn cancel_request(transfer_id: &str, reason: &str) -> ControlRequest {
    ControlRequest::Cancel {
        transfer_id: transfer_id.to_owned(),
        reason: reason.to_owned(),
        force: false,
    }
}

fn accept_request(transfer_id: &str, destination: Option<&Path>) -> ControlRequest {
    ControlRequest::InboxAccept {
        transfer_id: transfer_id.to_owned(),
        destination: destination.map(Path::to_owned),
    }
}

fn operation(answer: ControlResponse) -> TransferOperationResponse {
    match answer {
        ControlResponse::TransferOperation(done) => done,
        other => panic!("{other:?}"),
    }
}

fn cancelled(answer: Result<ControlResponse, TransferServiceError>) -> CancelResponse {
    match answer.expect("an answer") {
        ControlResponse::Cancel(done) => done,
        other => panic!("{other:?}"),
    }
}

fn error_type<T: fmt::Debug>(answer: Result<T, TransferServiceError>) -> &'static str {
    answer.expect_err("an error").cli_error_type()
}

fn offer(transfer_id: &str, content: &[u8]) -> Offer {
    Offer {
        transfer_id: transfer_id.to_owned(),
        recipient: "bob".to_owned(),
        file_name: "report.bin".to_owned(),
        total_bytes: content.len() as u64,
        expected_sha256: sha256(content),
        chunk_size: 16 * KIB,
        expires_at_epoch_secs: None,
        force_restart: false,
    }
}

fn say(session: &mut BlockingSession, says: &SenderSays) -> ReceiverSays {
    session.run(async |cx, session| {
        session.send(cx, says).await.expect("send");
        hear_any(cx, session).await
    })
}

fn say_offer(session: &mut BlockingSession, offer: &Offer) -> ReceiverSays {
    say(session, &SenderSays::Offer(offer.clone()))
}

fn push(session: &mut BlockingSession, piece: &[u8]) -> ReceiverSays {
    session.run(async |cx, session| {
        session.send_data(cx, piece).await.expect("send");
        hear_any(cx, session).await
    })
}

async fn hear_any(cx: &Cx, session: &mut Session) -> ReceiverSays {
    let heard = session.receive_message(cx, TIMEOUT, MAX_REQUEST_BYTES);
    heard.await.expect("an answer")
}

fn stored(says: ReceiverSays) -> Position {
    match says {
        ReceiverSays::Stored(position) => position,
        other => panic!("{other:?}"),
    }
}

fn refused(says: ReceiverSays) -> TransferServiceError {
    match says {
        ReceiverSays::Refused { error } => error,
        other => panic!("{other:?}"),
    }
}

/// Waits until `done` holds.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(2));
    }
}

// ---------------------------------------------------------------------------
// Sending and going on
// ---------------------------------------------------------------------------

#[test]
fn a_file_arrives_whole_and_is_published_once() {
    let pair = Pair::new();
    for (id, len) in [("empty", 0), ("small", 1), ("large", 100 * KIB + 7)] {
        let content = content(len);
        let source = pair.file(id, &content);
        let request = pair.start_request(id, &source);
        let first = pair.start("first", request.clone()).expect("sent");
        assert_eq!(first.status, "completed", "{id}");
        assert_eq!(first.bytes_transferred_this_attempt, len as u64, "{id}");
        assert_eq!((first.published, first.publication_count), (true, 1));
        let path = first.published_path.as_deref().expect("a path");
        assert_eq!(fs::read(path).expect("read"), content, "{id}");
        assert!(!pair.staging(id).exists(), "{id}");

        let again = pair.start("again", request).expect("sent before");
        assert_eq!(again.status, "already_published", "{id}");
        assert_eq!(again.bytes_transferred_this_attempt, 0, "{id}");
        assert_eq!(pair.received(id).publication_count, 1, "{id}");
        // The transaction ids are used again for the next file.
        let mut state = pair.sender.shared.state.lock();
        state.transactions.clear();
    }
}

#[test]
fn a_request_is_carried_out_once_however_often_it_comes() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(64 * KIB));
    let request = pair.start_request("report", &source);
    let together = Barrier::new(8);
    let answers = thread::scope(|scope| {
        let one = || {
            together.wait();
            pair.start("same", request.clone()).expect("sent")
        };
        [(); 8]
            .map(|()| scope.spawn(one))
            .map(|one| one.join().expect("an answer"))
    });
    let first = answers.iter().filter(|answer| !answer.idempotent_replay);
    assert_eq!(first.count(), 1);
    for answer in &answers {
        assert_eq!(answer.status, "completed");
        assert_eq!(answer.bytes_transferred_this_attempt, 64 * KIB as u64);
    }

    // The same id does not stand for anything else, also after a restart.
    let pair = pair.restarted(false);
    let replay = pair.start("same", request).expect("recorded");
    assert!(replay.idempotent_replay);
    let other = pair.start("same", pair.start_request("other", &source));
    assert_eq!(error_type(other), "atp_duplicate_conflict");
    assert!(pair.sender.inspect_transfer("other").is_none());
}

#[test]
fn a_request_that_failed_can_be_repeated() {
    let pair = Pair::new();
    let missing = pair.resume("again", "report", false);
    assert_eq!(error_type(missing), "atp_transfer_not_found");
    let source = pair.file("report.bin", &content(40 * KIB));
    let mut request = pair.start_request("report", &source);
    request.stop_after_chunks = Some(1);
    let stopped = pair.start("start", request).expect("stopped");
    assert_eq!(stopped.status, "interrupted_checkpointed");
    let resumed = pair.resume("again", "report", false).expect("resumed");
    assert_eq!(
        (resumed.status.as_str(), resumed.idempotent_replay),
        ("completed", false)
    );
}

#[test]
fn a_transfer_goes_on_when_its_caller_leaves() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(256 * KIB));
    let request = ControlRequest::StartTransfer(pair.start_request("report", &source));
    let caller = client(pair.sender.control_addr(), "alice");
    let mut session = BlockingSession::open(&caller.target, TIMEOUT).expect("a session");
    session.run(async |cx, session| {
        let message = ControlMessage {
            transaction_id: "start",
            request: &request,
        };
        session.send(cx, &message).await.expect("send");
    });
    until("the transfer has begun", || {
        pair.sender.inspect_transfer("report").is_some()
    });
    drop(session);
    until("the transfer is complete", || {
        pair.sent("report").state == TransferLifecycleState::Published
    });
    let answer = pair.call("start", &request).map(operation);
    assert!(answer.expect("recorded").idempotent_replay);
}

#[test]
fn an_interrupted_transfer_goes_on_after_the_last_confirmed_piece() {
    let pair = Pair::new();
    let content = content(100 * KIB);
    let source = pair.file("report.bin", &content);
    let mut request = pair.start_request("report", &source);
    request.stop_after_chunks = Some(3);
    let stopped = pair.start("start", request).expect("stopped");
    assert_eq!(stopped.status, "interrupted_checkpointed");
    assert_eq!(
        (stopped.bytes_checkpointed, stopped.published),
        (48 * KIB as u64, false)
    );
    until("the receiver has noticed", || {
        pair.received("report").state == TransferLifecycleState::Checkpointed
    });

    // A piece that was written and not confirmed does not count.
    let staging = pair.staging("report");
    let mut partial = fs::read(&staging).expect("the partial file");
    assert_eq!(partial, content[..48 * KIB]);
    partial.extend_from_slice(b"never confirmed");
    fs::write(&staging, partial).expect("write");

    let pair = pair.restarted(false);
    assert_eq!(
        pair.sent("report").state,
        TransferLifecycleState::Checkpointed
    );
    let resumed = pair.resume("resume", "report", false).expect("resumed");
    assert_eq!(resumed.status, "completed");
    assert_eq!(resumed.resumed_from_bytes, 48 * KIB as u64);
    assert_eq!(resumed.bytes_transferred_this_attempt, 52 * KIB as u64);
    let path = resumed.published_path.expect("a path");
    assert_eq!(fs::read(path).expect("read"), content);
}

#[test]
fn a_partial_file_that_has_changed_is_not_continued() {
    let pair = Pair::new();
    let content = content(64 * KIB);
    let source = pair.file("report.bin", &content);
    for (id, damage) in [
        ("changed", Some(vec![0; 32 * KIB])),
        ("short", Some(content[..20 * KIB].to_vec())),
        ("gone", None),
    ] {
        let mut request = pair.start_request(id, &source);
        request.stop_after_chunks = Some(2);
        pair.start(id, request).expect("stopped");
        until("the receiver has noticed", || {
            pair.received(id).state == TransferLifecycleState::Checkpointed
        });
        match damage {
            Some(damage) => fs::write(pair.staging(id), damage).expect("write"),
            None => fs::rename(pair.staging(id), pair.dir.path().join("moved")).expect("move"),
        }
        for attempt in ["one", "two"] {
            let resumed = pair.resume(&format!("{id}-{attempt}"), id, false);
            assert_eq!(error_type(resumed), "atp_integrity_failed", "{id}");
            let received = pair.received(id);
            assert_eq!(received.state, TransferLifecycleState::Failed, "{id}");
            assert!(received.failure_detail.is_some(), "{id}");
            assert_eq!(pair.sent(id).state, TransferLifecycleState::Checkpointed);
        }
        let forced = pair.resume(&format!("{id}-forced"), id, true);
        let forced = forced.expect("started over");
        assert_eq!(
            (forced.resumed_from_bytes, forced.published),
            (0, true),
            "{id}"
        );
        let path = forced.published_path.expect("a path");
        assert_eq!(fs::read(path).expect("read"), content, "{id}");
    }
}

#[test]
fn a_source_that_has_changed_is_not_sent() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(64 * KIB));
    let mut request = pair.start_request("report", &source);
    request.stop_after_chunks = Some(2);
    pair.start("start", request.clone()).expect("stopped");
    fs::write(&source, content(65 * KIB)).expect("write");
    let resumed = pair.resume("resume", "report", false);
    assert_eq!(error_type(resumed), "atp_integrity_failed");
    let restarted = pair.start("again", request);
    assert_eq!(error_type(restarted), "atp_duplicate_conflict");
    fs::rename(&source, source.with_extension("moved")).expect("move");
    let resumed = pair.resume("resume", "report", false);
    assert_eq!(error_type(resumed), "atp_integrity_failed");
}

#[test]
fn ids_that_differ_in_case_alone_do_not_share_files() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(KIB));
    pair.start("one", pair.start_request("report", &source))
        .expect("sent");
    let other = pair.start("two", pair.start_request("Report", &source));
    assert_eq!(error_type(other), "atp_duplicate_conflict");
    let mut session = pair.data_session("alice");
    let other = refused(say_offer(&mut session, &offer("REPORT", b"other")));
    assert_eq!(other.cli_error_type(), "atp_duplicate_conflict");
}

#[test]
fn a_publication_that_a_crash_cut_off_is_completed() {
    let pair = Pair::in_dir(directory(), true);
    let content = content(20 * KIB);
    let source = pair.file("report.bin", &content);
    let request = pair.start_request("report", &source);
    pair.start("start", request).expect("sent");
    let mut record = pair.received("report");
    let published = record.published_path.take().expect("a path");
    record.state = TransferLifecycleState::InProgress;
    record.publication_count = 0;
    record.published_sha256 = None;

    // As if the service had been killed after the file had its name and before that was on record.
    let state = pair.dir.path().join("receiver");
    let (transfers, inbox) = (state.join(TRANSFERS), state.join(INBOX));
    let Pair {
        dir,
        sender,
        receiver,
    } = pair;
    drop((sender, receiver));
    let json = serde_json::to_vec(&record).expect("json");
    fs::write(transfers.join("report.json"), json).expect("write");
    fs::rename(inbox.join("report.json"), dir.path().join("moved")).expect("move");

    let pair = Pair::in_dir(dir, true);
    let record = pair.received("report");
    assert_eq!(record.state, TransferLifecycleState::Published);
    assert_eq!(record.published_path, Some(published.clone()));
    assert_eq!(record.publication_count, 1);
    let entry = pair.receiver.inspect_inbox_entry("report");
    let entry = entry.expect("an entry");
    assert_eq!(entry.state, InboxEntryState::Pending);
    assert_eq!(fs::read(published).expect("read"), content);
}

// ---------------------------------------------------------------------------
// The data plane
// ---------------------------------------------------------------------------

#[test]
fn bytes_beyond_the_announced_ones_are_not_written() {
    let pair = Pair::new();
    let content = content(10);
    for (id, first, last) in [
        ("at-once", 0, 11),
        ("one-more", 10, 1),
        ("nothing", 4, 0),
        ("second-offer", 4, usize::MAX),
    ] {
        let mut session = pair.data_session("alice");
        let position = stored(say_offer(&mut session, &offer(id, &content)));
        assert_eq!((position.bytes, position.chunks), (0, 0));
        if first > 0 {
            let position = stored(push(&mut session, &content[..first]));
            assert_eq!(position.bytes, first as u64);
            assert_eq!(position.sha256, sha256(&content[..first]));
        }
        let answer = if last == usize::MAX {
            say_offer(&mut session, &offer(id, &content))
        } else {
            push(&mut session, &vec![1; last])
        };
        refused(answer);
        let staged = fs::read(pair.staging(id)).expect("the partial file");
        assert_eq!(staged, content[..first], "{id}");
        assert_eq!(pair.received(id).bytes_checkpointed, first as u64, "{id}");
    }
}

#[test]
fn only_the_announced_content_is_published() {
    let pair = Pair::new();
    let content = content(10);
    let mut session = pair.data_session("alice");
    stored(say_offer(&mut session, &offer("short", &content)));
    stored(push(&mut session, &content[..9]));
    let short = refused(say(&mut session, &SenderSays::Finish));
    assert_eq!(short.cli_error_type(), "atp_integrity_failed");
    assert!(short.to_string().contains("9/10 bytes"), "{short}");

    let mut session = pair.data_session("alice");
    stored(say_offer(&mut session, &offer("wrong", &content)));
    stored(push(&mut session, b"0123456789"));
    let wrong = refused(say(&mut session, &SenderSays::Finish));
    assert_eq!(wrong.cli_error_type(), "atp_integrity_failed");
    assert_eq!(pair.received("wrong").state, TransferLifecycleState::Failed);

    for id in ["short", "wrong"] {
        let published = pair.dir.path().join("receiver").join(PUBLISHED).join(id);
        assert!(!published.exists(), "{id}");
        assert_eq!(pair.received(id).publication_count, 0, "{id}");
    }
}

#[test]
fn an_offer_has_to_fit_what_is_known() {
    let pair = Pair::new();
    let content = content(10);
    let good = offer("report", &content);
    let mut session = pair.data_session("alice");
    stored(say_offer(&mut session, &good));
    stored(push(&mut session, &content[..5]));
    let answer = |label: &str, offer: &Offer| {
        let mut session = pair.data_session(label);
        refused(say_offer(&mut session, offer)).cli_error_type()
    };
    let changed = |change: &dyn Fn(&mut Offer)| {
        let mut offer = good.clone();
        offer.force_restart = true;
        change(&mut offer);
        answer("alice", &offer)
    };
    let conflict = "atp_duplicate_conflict";
    let unknown = "invalid_argument";
    assert_eq!(
        changed(&|offer| offer.recipient = "alice".to_owned()),
        conflict
    );
    assert_eq!(
        changed(&|offer| offer.file_name = "other".to_owned()),
        conflict
    );
    assert_eq!(changed(&|offer| offer.total_bytes = 11), conflict);
    assert_eq!(
        changed(&|offer| offer.expected_sha256 = sha256(b"")),
        conflict
    );
    assert_eq!(
        changed(&|offer| offer.expected_sha256 = "0".to_owned()),
        unknown
    );
    assert_eq!(
        changed(&|offer| offer.file_name = "../other".to_owned()),
        unknown
    );
    assert_eq!(
        changed(&|offer| offer.transfer_id = "../other".to_owned()),
        unknown
    );
    assert_eq!(changed(&|offer| offer.recipient = String::new()), unknown);
    let mut again = good.clone();
    again.force_restart = true;
    assert_eq!(answer("bob", &again), "atp_forbidden_hidden");
    assert_eq!(answer("clerk", &again), "atp_forbidden_hidden");

    // None of them has disturbed the connection that is at work.
    let position = stored(push(&mut session, &content[5..]));
    assert_eq!(position.bytes, 10);
    match say(&mut session, &SenderSays::Finish) {
        ReceiverSays::Published { path, .. } => {
            assert_eq!(fs::read(path).expect("read"), content);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_new_connection_takes_a_transfer_over() {
    let pair = Pair::new();
    let content = content(10);
    let offer = offer("report", &content);
    let mut old = pair.data_session("alice");
    stored(say_offer(&mut old, &offer));
    stored(push(&mut old, &content[..4]));
    let mut new = pair.data_session("alice");
    let started = Instant::now();
    let position = stored(say_offer(&mut new, &offer));
    assert!(started.elapsed() < TAKEOVER_TIME, "{:?}", started.elapsed());
    assert_eq!((position.bytes, position.chunks), (4, 1));
    let told = old.run(async |cx, session| hear_any(cx, session).await);
    assert_eq!(
        refused(told).cli_error_type(),
        "atp_invalid_state_transition"
    );
    assert_eq!(stored(push(&mut new, &content[4..])).bytes, 10);
    assert!(matches!(
        say(&mut new, &SenderSays::Finish),
        ReceiverSays::Published { count: 1, .. }
    ));
    // Whoever asks now hears that it is over.
    let mut late = pair.data_session("alice");
    assert!(matches!(
        say_offer(&mut late, &offer),
        ReceiverSays::Published { count: 1, .. }
    ));
}

#[test]
fn silent_connections_hold_nobody_up() {
    let pair = Pair::new();
    let silent: Vec<_> = (0..20)
        .flat_map(|_| [pair.receiver.data_addr(), pair.sender.control_addr()])
        .map(|addr| TcpStream::connect(addr).expect("connect"))
        .collect();
    let mut idle = pair.data_session("alice");
    stored(say_offer(&mut idle, &offer("idle", b"0123456789")));
    let source = pair.file("report.bin", &content(64 * KIB));
    let started = Instant::now();
    pair.start("start", pair.start_request("report", &source))
        .expect("sent");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    drop((silent, idle));
}

// ---------------------------------------------------------------------------
// Cancel
// ---------------------------------------------------------------------------

#[test]
fn a_cancel_stops_a_running_transfer_on_both_sides() {
    let pair = Pair::new();
    // Each piece waits for the disk several times, so this would take a while.
    let source = pair.file("report.bin", &content(16 * KIB * KIB));
    let mut request = pair.start_request("report", &source);
    request.chunk_size = Some(KIB);
    thread::scope(|scope| {
        let sending = scope.spawn(|| pair.start("start", request));
        until("pieces arrive", || {
            let sent = pair.sender.inspect_transfer("report");
            sent.is_some_and(|sent| sent.chunks_checkpointed > 2)
        });
        // How long this takes is measured in E2E-ATPNET-04, which has the machine for itself.
        let answer = cancelled(pair.call("cancel", &cancel_request("report", "wrong file")));
        assert_eq!(answer.final_outcome, "cancelled_before_publication");
        assert_eq!(answer.cancel_effect, "stopped_before_publication");
        assert!(!answer.published && answer.cancel_accepted);
        let sent = sending.join().expect("an answer").expect_err("cancelled");
        assert_eq!(sent.cli_error_type(), "atp_invalid_state_transition");
        assert!(sent.to_string().contains("wrong file"), "{sent}");
    });
    until("the receiver knows", || {
        pair.received("report").state == TransferLifecycleState::CancelledBeforePublication
    });
    let received = pair.received("report");
    assert_eq!(received.cancel_reason.as_deref(), Some("wrong file"));
    assert!(received.bytes_checkpointed < received.total_bytes);

    // It stays cancelled, and the first reason stays.
    let resumed = pair.resume("resume", "report", true);
    assert_eq!(error_type(resumed), "atp_invalid_state_transition");
    let again = cancelled(pair.call("cancel-2", &cancel_request("report", "another reason")));
    assert_eq!(again.reason, "wrong file");
}

#[test]
fn a_receiver_whose_disk_is_slow_hears_of_a_cancel_afterwards() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(16 * KIB * KIB));
    let mut request = pair.start_request("report", &source);
    request.chunk_size = Some(KIB);
    thread::scope(|scope| {
        let sending = scope.spawn(|| pair.start("start", request));
        until("pieces arrive", || {
            let sent = pair.sender.inspect_transfer("report");
            sent.is_some_and(|sent| sent.chunks_checkpointed > 2)
        });
        // As long as this is held, the receiver cannot record anything.
        let disk = pair.receiver.shared.files.lock();
        let answer = cancelled(pair.call("cancel", &cancel_request("report", "wrong file")));
        assert_eq!(answer.final_outcome, "cancelled_before_publication");
        // The one who wanted it sent does not wait for the disk of the receiver.
        let sent = sending.join().expect("an answer").expect_err("cancelled");
        assert_eq!(sent.cli_error_type(), "atp_invalid_state_transition");
        assert!(!pair.received("report").state.is_terminal());
        drop(disk);
    });
    until("the receiver knows", || {
        pair.received("report").state == TransferLifecycleState::CancelledBeforePublication
    });
    let received = pair.received("report");
    assert_eq!(received.cancel_reason.as_deref(), Some("wrong file"));
}

#[test]
fn a_receiver_hears_of_the_cancel_of_an_interrupted_transfer() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(64 * KIB));
    for id in ["reached", "gone"] {
        let mut request = pair.start_request(id, &source);
        request.stop_after_chunks = Some(2);
        let sent = pair.start(&format!("start-{id}"), request).expect("sent");
        assert_eq!(sent.status, "interrupted_checkpointed", "{id}");
    }
    let answer = cancelled(pair.call("cancel", &cancel_request("reached", "stop")));
    assert_eq!(answer.final_outcome, "cancelled_before_publication");
    until("the receiver knows", || {
        pair.received("reached").state == TransferLifecycleState::CancelledBeforePublication
    });
    let received = pair.received("reached");
    assert_eq!(received.cancel_reason.as_deref(), Some("stop"));
    assert_eq!(received.chunks_checkpointed, 2);

    // A service that still tries to tell a receiver stops at once.
    let Pair {
        dir: _dir,
        sender,
        receiver,
    } = pair;
    receiver.shutdown();
    let there = client(sender.control_addr(), "alice");
    let answer = cancelled(there.call("cancel-gone", &cancel_request("gone", "stop")));
    assert_eq!(answer.final_outcome, "cancelled_before_publication");
    let started = Instant::now();
    sender.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_cancel_on_the_side_of_the_receiver_reaches_the_sender() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(16 * KIB * KIB));
    let mut request = pair.start_request("report", &source);
    request.chunk_size = Some(KIB);
    thread::scope(|scope| {
        let sending = scope.spawn(|| pair.start("start", request));
        until("pieces arrive", || {
            let received = pair.receiver.inspect_transfer("report");
            received.is_some_and(|received| received.chunks_checkpointed > 2)
        });
        let there = client(pair.receiver.control_addr(), "alice");
        let answer = there.call("cancel", &cancel_request("report", "disk is full"));
        assert_eq!(
            cancelled(answer).final_outcome,
            "cancelled_before_publication"
        );
        let sent = sending.join().expect("an answer").expect_err("cancelled");
        assert_eq!(sent.cli_error_type(), "atp_invalid_state_transition");
    });
    let sent = pair.sent("report");
    assert_eq!(
        sent.state,
        TransferLifecycleState::CancelledBeforePublication
    );
    assert_eq!(sent.cancel_reason.as_deref(), Some("disk is full"));
}

/// How a [`Stage`] treats one connection.
#[derive(Debug, Clone, Copy)]
enum Play {
    /// Takes the file, and publishes it once the gate is open.
    PublishAtTheGate,
    /// Takes the file, and leaves when it is asked to publish it.
    LeaveAtTheEnd,
    /// Says that it has published the file before.
    PublishedBefore,
}

/// A receiver that follows a script.
struct Stage {
    plays: Mutex<VecDeque<Play>>,
    /// What it heard apart from offers.
    heard: Mutex<Vec<String>>,
    gate: AtomicBool,
    opened: Notify,
}

impl Stage {
    fn new(plays: impl IntoIterator<Item = Play>) -> (Arc<Self>, OwnRuntime, SocketAddr) {
        let stage = Arc::new(Self {
            plays: Mutex::new(plays.into_iter().collect()),
            heard: Mutex::new(Vec::new()),
            gate: AtomicBool::new(false),
            opened: Notify::new(),
        });
        let service = Arc::clone(&stage);
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let started = OwnRuntime::start(async |cx: Cx| {
            let carrier = ServiceCarrier::loopback();
            let (addr, _) = service_session::start(&cx, any, carrier, service).await?;
            Ok::<_, SessionError>(addr)
        });
        let (runtime, addr) = started.expect("start");
        (stage, runtime, addr)
    }

    fn open_gate(&self) {
        self.gate.store(true, Ordering::SeqCst);
        self.opened.notify_waiters();
    }

    fn heard(&self) -> Vec<String> {
        self.heard.lock().clone()
    }

    async fn play(&self, cx: &Cx, session: &mut Session) -> Result<(), SessionError> {
        let play = self
            .plays
            .lock()
            .pop_front()
            .expect("a connection too many");
        let first = session.receive_message(cx, TIMEOUT, MAX_REQUEST_BYTES);
        let SenderSays::Offer(offer) = first.await? else {
            panic!("no offer");
        };
        let published = ReceiverSays::Published {
            path: PathBuf::from("/somewhere/else"),
            sha256: offer.expected_sha256,
            count: 1,
        };
        if matches!(play, Play::PublishedBefore) {
            return session.send(cx, &published).await;
        }
        let mut hasher = Sha256::new();
        let mut position = Position {
            bytes: 0,
            chunks: 0,
            sha256: digest(&hasher),
        };
        let limits = FrameLimits {
            message: MAX_REQUEST_BYTES,
            data: MAX_PIECE_BYTES,
        };
        loop {
            session
                .send(cx, &ReceiverSays::Stored(position.clone()))
                .await?;
            match session.receive(cx, TIMEOUT, limits).await? {
                Frame::Data(piece) => {
                    hasher.update(&piece);
                    position = Position {
                        bytes: position.bytes + piece.len() as u64,
                        chunks: position.chunks + 1,
                        sha256: digest(&hasher),
                    };
                }
                Frame::Message(message) => match decode(&message)? {
                    SenderSays::Withdraw { reason } => {
                        self.heard.lock().push(format!("withdraw: {reason}"));
                        return session.send(cx, &ReceiverSays::Cancelled { reason }).await;
                    }
                    SenderSays::Finish => {
                        self.heard.lock().push("finish".to_owned());
                        if matches!(play, Play::LeaveAtTheEnd) {
                            return Ok(());
                        }
                        let open = self.opened.wait_until(|| self.gate.load(Ordering::SeqCst));
                        session.working(cx, open).await?;
                        return session.send(cx, &published).await;
                    }
                    SenderSays::Offer(_) => panic!("a second offer"),
                },
            }
        }
    }
}

/// Opens the gate when it goes, so that a test whose assertion fails comes to its end too.
struct GateKeeper<'a>(&'a Stage);

impl Drop for GateKeeper<'_> {
    fn drop(&mut self) {
        self.0.open_gate();
    }
}

impl Service for Stage {
    fn name(&self) -> ServiceName {
        DATA_SERVICE
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        Some(secret(caller).into())
    }

    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        let _ = self.play(&cx, &mut session).await;
    }
}

#[test]
fn a_cancel_during_the_publication_says_that_it_does_not_know() {
    let pair = Pair::new();
    let (stage, _runtime, addr) = Stage::new([Play::PublishAtTheGate]);
    let source = pair.file("report.bin", &content(40 * KIB));
    let request = start_request("report", &source, addr);
    thread::scope(|scope| {
        let gate = GateKeeper(&stage);
        let sending = scope.spawn(|| pair.start("start", request));
        until("the receiver is asked to publish", || {
            stage.heard() == ["finish"]
        });
        // It does not wait for the publication, which cannot end before the gate opens.
        let answer = cancelled(pair.call("cancel", &cancel_request("report", "too late")));
        assert_eq!(answer.final_outcome, "publication_in_progress");
        assert_eq!(answer.cancel_effect, "publication_not_stopped");
        assert!(!answer.published);
        assert!(!pair.sent("report").state.is_terminal());

        drop(gate);
        let sent = sending.join().expect("an answer").expect("sent");
        assert_eq!((sent.status.as_str(), sent.published), ("completed", true));
    });
    // The same request finds the outcome, for it was not settled before.
    let answer = cancelled(pair.call("cancel", &cancel_request("report", "too late")));
    assert_eq!(answer.final_outcome, "published_before_cancel");
    assert!(answer.published && !answer.idempotent_replay);
    assert!(pair.sent("report").cancel_recorded_after_publication);
    assert_eq!(stage.heard(), ["finish"]);
}

#[test]
fn a_cancel_asks_the_receiver_whether_it_has_published() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(40 * KIB));
    for (id, then, outcome, heard) in [
        (
            "published",
            Play::PublishedBefore,
            "published_before_cancel",
            vec!["finish"],
        ),
        (
            "not-published",
            Play::PublishAtTheGate,
            "cancelled_before_publication",
            vec!["finish", "withdraw: stop"],
        ),
    ] {
        let (stage, runtime, addr) = Stage::new([Play::LeaveAtTheEnd, then]);
        let sent = pair.start(&format!("start-{id}"), start_request(id, &source, addr));
        assert_eq!(error_type(sent), "atp_service_unavailable");
        let sent = pair.sent(id);
        assert_eq!(sent.state, TransferLifecycleState::Checkpointed);
        assert!(sent.publication_requested && sent.failure_detail.is_some());
        let answer = pair.call(&format!("cancel-{id}"), &cancel_request(id, "stop"));
        assert_eq!(cancelled(answer).final_outcome, outcome);
        assert_eq!(stage.heard(), heard);
        assert!(!pair.sent(id).publication_requested);
        drop(runtime);
    }

    // Without the receiver there is no telling.
    let (_, runtime, addr) = Stage::new([Play::LeaveAtTheEnd]);
    let sent = pair.start("start", start_request("unknown", &source, addr));
    assert_eq!(error_type(sent), "atp_service_unavailable");
    drop(runtime);
    let answer = cancelled(pair.call("cancel", &cancel_request("unknown", "stop")));
    assert_eq!(answer.final_outcome, "publication_in_progress");
    assert!(pair.sent("unknown").cancel_requested);
}

#[test]
fn a_caller_has_a_limited_number_of_requests_under_way() {
    let pair = Pair::new();
    let plays = [Play::PublishAtTheGate; MAX_UNDERWAY_PER_CALLER];
    let (stage, _runtime, addr) = Stage::new(plays);
    let source = pair.file("report.bin", b"content");
    let caller = client(pair.sender.control_addr(), "alice");
    for number in 0..MAX_UNDERWAY_PER_CALLER {
        let id = format!("transfer-{number}");
        let request = ControlRequest::StartTransfer(start_request(&id, &source, addr));
        let mut session = BlockingSession::open(&caller.target, TIMEOUT).expect("a session");
        session.run(async |cx, session| {
            let message = ControlMessage {
                transaction_id: &id,
                request: &request,
            };
            session.send(cx, &message).await.expect("send");
        });
        until("the request is under way", || {
            pair.sender.shared.state.lock().underway.len() > number
        });
    }
    let more = pair.call("more", &cancel_request("transfer-0", "stop"));
    assert_eq!(error_type(more), "atp_service_unavailable");
    let others = client(pair.sender.control_addr(), "operator");
    let clear = others.call("clear", &ControlRequest::InboxClear);
    clear.expect("another caller is not concerned");
    stage.open_gate();
    until("all are complete", || {
        pair.sender.shared.state.lock().underway.is_empty()
    });
    let transfers = pair.sender.shared.state.lock().transfers.clone();
    assert_eq!(transfers.len(), MAX_UNDERWAY_PER_CALLER);
    for transfer in transfers.values() {
        assert_eq!(transfer.state, TransferLifecycleState::Published);
    }
}

// ---------------------------------------------------------------------------
// Accounts of one service at another
// ---------------------------------------------------------------------------

#[test]
fn the_secret_of_an_administrator_stays_on_its_machine() {
    let pair = Pair::new();
    let source = pair.file("report.bin", b"content");
    // The receiver has the operator's account as well, so it would take the file.
    let request = ControlRequest::StartTransfer(pair.start_request("report", &source));
    let operator = client(pair.sender.control_addr(), "operator");
    let refused = operator.call("start", &request).expect_err("no account");
    assert_eq!(refused.cli_error_type(), "invalid_argument");
    let shown = refused.to_string();
    assert!(
        shown.contains("no account at the service of \"bob\""),
        "{shown}"
    );
    assert!(pair.sender.inspect_transfer("report").is_none());
    assert!(pair.receiver.inspect_transfer("report").is_none());
}

/// Two machines, each with its own administrator, that share one secret.
#[test]
fn what_the_recipient_knows_opens_nothing_of_the_administrator() {
    let dir = directory();
    let shared = "between the two machines";
    let machine = |name: &str, administrator: &str, other: &str| {
        let own = secret(administrator);
        let own = CallerCredential::with_scopes(administrator, own, [CallerScope::Admin]);
        let mut config = TransferServiceConfig::loopback_with_caller(dir.path().join(name), own);
        config.add_caller(CallerCredential::standard(other, shared));
        let here = account(administrator, shared.to_owned());
        config.accounts_at_peers.insert(other.to_owned(), here);
        AtpTransferService::start(config).expect("start")
    };
    let sender = machine("sender", "alice", "bob");
    let receiver = machine("receiver", "bob", "alice");
    let content = content(100 * KIB);
    let source = dir.path().join("alice/out/report.bin");
    fs::write(&source, &content).expect("write");

    let alice = client(sender.control_addr(), "alice");
    let mut request = start_request("report", &source, receiver.data_addr());
    request.stop_after_chunks = Some(2);
    let stopped = alice.call("start", &ControlRequest::StartTransfer(request));
    assert!(!operation(stopped.expect("stopped")).published);
    let resume = ControlRequest::Resume {
        transfer_id: "report".to_owned(),
        force: false,
        verbose: false,
        remote_data_addr: None,
    };
    let sent = operation(alice.call("resume", &resume).expect("sent"));
    assert_eq!(
        (sent.resumed_from_bytes, sent.published),
        (32 * KIB as u64, true)
    );
    let received = receiver.inspect_transfer("report").expect("received");
    assert_eq!((&*received.owner, &*received.recipient), ("alice", "bob"));
    let path = received.published_path.expect("published");
    assert_eq!(fs::read(path).expect("read"), content);

    // Bob's machine has two secrets. Neither makes it Alice on her machine.
    let everything = ControlRequest::TransferStatus {
        transfer_id: None,
        explain: false,
    };
    for known in [secret("bob"), shared.to_owned()] {
        let as_alice = AtpTransferClient::new(sender.control_addr().to_string(), "alice", known);
        assert_eq!(
            error_type(as_alice.call("look", &everything)),
            "atp_unauthenticated"
        );
    }
    // As itself it may ask, and names no file of hers.
    let bob = AtpTransferClient::new(sender.control_addr().to_string(), "bob", shared);
    bob.call("look", &everything).expect("known");
    let request = start_request("theft", &source, receiver.data_addr());
    let theft = bob.call("theft", &ControlRequest::StartTransfer(request));
    assert_eq!(error_type(theft), "atp_forbidden_hidden");
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

#[test]
fn a_caller_sends_only_what_is_below_its_directory() {
    let pair = Pair::new();
    let dir = pair.dir.path();
    fs::write(dir.join("bob/out/private"), b"private").expect("write");
    fs::write(dir.join("alice/private"), b"private").expect("write");
    pair.file("report.bin", b"content");
    fs::create_dir(dir.join("alice/out/below")).expect("create");
    fs::write(dir.join("alice/out/below/inner"), b"inner").expect("write");

    let start = |label: &str, id: &str, path: &Path| {
        let mut request = pair.start_request(id, path);
        if label == "operator" {
            request.recipient = "carol".to_owned();
        }
        let request = ControlRequest::StartTransfer(request);
        let answer = client(pair.sender.control_addr(), label).call(id, &request);
        answer.map(operation)
    };
    for (id, path) in [
        ("plain", dir.join("alice/out/report.bin")),
        ("relative", PathBuf::from("report.bin")),
        ("deeper", PathBuf::from("below/inner")),
    ] {
        assert!(start("alice", id, &path).expect(id).published);
    }

    let outside = [
        dir.join("bob/out/private"),
        dir.join("alice/private"),
        dir.join("not/there"),
        PathBuf::from("/etc/passwd"),
    ];
    for path in &outside {
        // Whether something is there does not show.
        let refused = start("alice", "outside", path).expect_err("outside");
        assert_eq!(refused.cli_error_type(), "atp_forbidden_hidden");
        let shown = refused.to_string().replace(&*path.to_string_lossy(), "");
        assert!(shown.contains("is not below the directory"), "{shown}");
    }
    let up = start("alice", "up", Path::new("../private"));
    assert_eq!(error_type(up), "invalid_argument");
    let homeless = start("homeless", "homeless", &dir.join("alice/out/report.bin"));
    assert_eq!(error_type(homeless), "atp_forbidden_hidden");
    let clerk = start("clerk", "clerk", &dir.join("alice/out/report.bin"));
    assert_eq!(error_type(clerk), "atp_forbidden_hidden");

    // An administrator on this machine may name any file, and says exactly which.
    assert!(
        start("operator", "any", &outside[0])
            .expect("sent")
            .published
    );
    let vague = start("operator", "vague", Path::new("report.bin"));
    assert_eq!(error_type(vague), "invalid_argument");
    let directory = start("operator", "directory", &dir.join("bob/out"));
    assert_eq!(error_type(directory), "invalid_argument");
}

#[cfg(unix)]
#[test]
fn no_link_leads_out_of_the_directory_of_a_caller() {
    use std::os::unix::fs::symlink;
    let pair = Pair::in_dir(directory(), true);
    let dir = pair.dir.path();
    let private = dir.join("bob/in");
    fs::write(private.join("private"), b"private").expect("write");
    for below in ["alice/out", "alice/in"] {
        symlink(&private, dir.join(below).join("way")).expect("link");
        symlink(private.join("private"), dir.join(below).join("file")).expect("link");
    }
    for (id, path) in [("way", "way/private"), ("file", "file")] {
        let sent = pair.start(id, pair.start_request(id, Path::new(path)));
        assert_eq!(error_type(sent), "atp_forbidden_hidden", "{path}");
    }

    let source = pair.file("report.bin", b"content");
    let mut request = pair.start_request("report", &source);
    request.recipient = "alice".to_owned();
    pair.start("start", request).expect("sent");
    let inbox = client(pair.receiver.control_addr(), "alice");
    let through = inbox.call("way", &accept_request("report", Some(Path::new("way/new"))));
    assert_eq!(error_type(through), "atp_forbidden_hidden");
    assert!(!private.join("new").exists());
    let onto = inbox.call("file", &accept_request("report", Some(Path::new("file"))));
    assert_eq!(error_type(onto), "atp_duplicate_conflict");
    assert_eq!(fs::read(private.join("private")).expect("read"), b"private");
}

#[test]
fn a_transfer_is_resumed_only_while_its_owner_may_name_the_source() {
    let pair = Pair::new();
    let source = pair.file("report.bin", &content(64 * KIB));
    let mut request = pair.start_request("report", &source);
    request.stop_after_chunks = Some(1);
    pair.start("start", request).expect("stopped");
    let Pair { dir, sender, .. } = pair;
    sender.shutdown();
    let mut elsewhere = config(dir.path(), "sender");
    let alice = elsewhere.callers.get_mut("alice").expect("alice");
    alice.source_root = Some(dir.path().join("alice/in"));
    let sender = AtpTransferService::start(elsewhere).expect("start");
    let resume = ControlRequest::Resume {
        transfer_id: "report".to_owned(),
        force: false,
        verbose: false,
        remote_data_addr: None,
    };
    let resumed = client(sender.control_addr(), "alice").call("resume", &resume);
    assert_eq!(error_type(resumed), "atp_forbidden_hidden");
}

// ---------------------------------------------------------------------------
// Inbox
// ---------------------------------------------------------------------------

/// Puts files in the inbox of Bob.
fn with_inbox(ids: &[&str]) -> Pair {
    let pair = Pair::in_dir(directory(), true);
    let source = pair.file("report.bin", b"content");
    for id in ids {
        pair.start(id, pair.start_request(id, &source))
            .expect("sent");
    }
    pair
}

#[test]
fn a_sender_can_withdraw_a_file_but_not_accept_it() {
    let pair = with_inbox(&["one", "two"]);
    let at_receiver = |label: &str| client(pair.receiver.control_addr(), label);
    let accepted = at_receiver("alice").call("hers", &accept_request("one", None));
    assert_eq!(error_type(accepted), "atp_forbidden_hidden");
    let accepted = at_receiver("bob").call("his", &accept_request("one", None));
    accepted.expect("the recipient still decides");

    let withdraw = ControlRequest::InboxReject {
        transfer_id: "two".to_owned(),
        reason: Some("the wrong file".to_owned()),
    };
    let withdrawn = at_receiver("alice").call("withdraw", &withdraw);
    withdrawn.expect("withdrawn");
    let accepted = at_receiver("bob").call("late", &accept_request("two", None));
    assert_eq!(error_type(accepted), "atp_invalid_state_transition");
}

#[test]
fn a_file_is_accepted_once_and_replaces_nothing() {
    let pair = with_inbox(&["one", "two", "three"]);
    let bob = client(pair.receiver.control_addr(), "bob");
    let home = pair.dir.path().join("bob/in");
    let place = |answer: ControlResponse| match answer {
        ControlResponse::InboxAccept(done) => PathBuf::from(done.destination),
        other => panic!("{other:?}"),
    };

    let together = Barrier::new(6);
    let answers = thread::scope(|scope| {
        let accept = |number: usize| {
            together.wait();
            let to = PathBuf::from(format!("new/{number}/report"));
            bob.call(
                &format!("accept-{number}"),
                &accept_request("one", Some(&to)),
            )
        };
        [0, 1, 2, 3, 4, 5]
            .map(|number| scope.spawn(move || accept(number)))
            .map(|one| one.join().expect("an answer"))
    });
    let (accepted, others): (Vec<_>, Vec<_>) = answers.into_iter().partition(Result::is_ok);
    assert_eq!(accepted.len(), 1);
    for other in others {
        assert_eq!(error_type(other), "atp_duplicate_conflict");
    }
    let accepted = accepted.into_iter().next().and_then(Result::ok);
    let accepted = place(accepted.expect("one"));
    assert_eq!(fs::read(&accepted).expect("read"), b"content");
    let files = (0..6).filter(|number| home.join(format!("new/{number}/report")).exists());
    assert_eq!(files.count(), 1);

    fs::write(home.join("taken"), b"older").expect("write");
    let onto = bob.call("onto", &accept_request("two", Some(Path::new("taken"))));
    assert_eq!(error_type(onto), "atp_duplicate_conflict");
    assert_eq!(fs::read(home.join("taken")).expect("read"), b"older");
    // Left by a run that was interrupted before it could be recorded.
    fs::write(home.join("same"), b"content").expect("write");
    let same = bob.call("same", &accept_request("two", Some(Path::new("same"))));
    assert_eq!(place(same.expect("accepted")), home.join("same"));
    // A directory gets the file under its own name, and without a place the service has one.
    let into = bob.call("into", &accept_request("three", Some(Path::new(""))));
    assert_eq!(error_type(into), "invalid_argument");
    let default = bob.call("default", &accept_request("three", None));
    let default = place(default.expect("accepted"));
    assert!(default.starts_with(pair.dir.path().join("receiver").join(INBOX_ACCEPTED)));
    let left: Vec<_> = fs::read_dir(&home)
        .expect("list")
        .map(|entry| entry.expect("an entry").file_name())
        .filter(|name| name.to_string_lossy().starts_with('.'))
        .collect();
    assert_eq!(left, [""; 0], "nothing half-written is left");
}

#[test]
fn a_staged_file_that_has_changed_is_not_accepted() {
    let pair = with_inbox(&["report"]);
    let entry = pair.receiver.inspect_inbox_entry("report");
    fs::write(entry.expect("an entry").staged_path, b"changed").expect("write");
    let bob = client(pair.receiver.control_addr(), "bob");
    let accepted = bob.call(
        "accept",
        &accept_request("report", Some(Path::new("report"))),
    );
    assert_eq!(error_type(accepted), "atp_integrity_failed");
    assert!(!pair.dir.path().join("bob/in/report").exists());
}

#[test]
fn only_the_two_concerned_see_an_entry() {
    let pair = with_inbox(&["report"]);
    let list = |label: &str| {
        let list = client(pair.receiver.control_addr(), label);
        match list.call("list", &ControlRequest::InboxList) {
            Ok(ControlResponse::InboxList(list)) => (
                list.count,
                list.visibility_state,
                list.hidden_entries_present,
            ),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(list("alice"), (1, VisibilityState::Populated, false));
    assert_eq!(list("bob"), (1, VisibilityState::Populated, false));
    assert_eq!(list("operator"), (1, VisibilityState::Populated, false));
    assert_eq!(list("clerk"), (0, VisibilityState::Hidden, true));
    let clerk = client(pair.receiver.control_addr(), "clerk");
    let accepted = clerk.call("accept", &accept_request("report", None));
    assert_eq!(error_type(accepted), "atp_forbidden_hidden");
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

#[test]
fn an_answer_that_got_lost_can_be_asked_for_again() {
    let pair = Pair::new();
    let source = pair.file("report.bin", b"content");
    let request = pair.start_request("report", &source);
    pair.sender.inject_drop_next_reply("start");
    let lost = pair.start("start", request.clone());
    match lost.expect_err("no answer") {
        TransferServiceError::LostReply { transaction_id, .. } => {
            assert_eq!(transaction_id, "start");
        }
        other => panic!("{other:?}"),
    }
    let again = pair.start("start", request).expect("recorded");
    assert!(again.published && again.idempotent_replay);
    assert_eq!(pair.received("report").publication_count, 1);
}

#[test]
fn a_service_that_stops_leaves_transfers_that_can_be_resumed() {
    let pair = Pair::new();
    let content = content(16 * KIB * KIB);
    let source = pair.file("report.bin", &content);
    let mut request = pair.start_request("report", &source);
    request.chunk_size = Some(KIB);
    let addr = pair.sender.control_addr();
    let sending = thread::spawn(move || {
        let request = ControlRequest::StartTransfer(request);
        client(addr, "alice").call("start", &request)
    });
    until("pieces arrive", || {
        let sent = pair.sender.inspect_transfer("report");
        sent.is_some_and(|sent| sent.chunks_checkpointed > 2)
    });
    let started = Instant::now();
    let pair = pair.restarted(false);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    let lost = sending.join().expect("an answer");
    assert!(matches!(
        error_type(lost),
        "atp_service_lost_reply" | "atp_service_unavailable"
    ));
    let sent = pair.sent("report");
    assert_eq!(sent.state, TransferLifecycleState::Checkpointed);
    let received = pair.received("report").bytes_checkpointed;
    assert!(
        received > 0 && received < content.len() as u64,
        "{received}"
    );
    let request = ControlRequest::Cancel {
        transfer_id: "report".to_owned(),
        reason: "enough".to_owned(),
        force: false,
    };
    let answer = cancelled(pair.call("cancel", &request));
    assert_eq!(answer.final_outcome, "cancelled_before_publication");
}

#[test]
fn a_service_starts_only_where_it_is_safe() {
    let dir = directory();
    let changed = |change: &dyn Fn(&mut TransferServiceConfig)| {
        let mut config = config(dir.path(), "service");
        change(&mut config);
        let refused = AtpTransferService::start(config).expect_err("not safe");
        assert_eq!(refused.cli_error_type(), "invalid_argument");
        refused.to_string()
    };
    let everywhere = SocketAddr::from(([0, 0, 0, 0], 0));
    let network = "not a loopback address";
    assert!(changed(&|config| config.control_listen = everywhere).contains(network));
    assert!(changed(&|config| config.data_listen = everywhere).contains(network));
    let alice = |config: &mut TransferServiceConfig, change: &dyn Fn(&mut CallerCredential)| {
        change(config.callers.get_mut("alice").expect("alice"));
    };
    let secret = changed(&|config| alice(config, &|alice| alice.secret.clear()));
    assert!(
        secret.contains("secret of caller 'alice' is empty"),
        "{secret}"
    );
    let name = changed(&|config| alice(config, &|alice| alice.caller_id = "carol".to_owned()));
    assert!(
        name.contains("caller 'carol' is listed as 'alice'"),
        "{name}"
    );
    let root = changed(&|config| alice(config, &|alice| alice.source_root = Some("out".into())));
    assert!(root.contains("not absolute"), "{root}");
    let at_bob = |secret: String| {
        changed(&|config| {
            let account = account("alice", secret.clone());
            config.accounts_at_peers.insert("bob".to_owned(), account);
        })
    };
    let empty = at_bob(String::new());
    assert!(empty.contains("service of 'bob' is empty"), "{empty}");
    let leaked = at_bob(self::secret("operator"));
    assert!(leaked.contains("administrator 'operator'"), "{leaked}");
    // A service does not send in the clear over a network either.
    let service = AtpTransferService::start(config(dir.path(), "service")).expect("start");
    fs::write(dir.path().join("alice/out/report"), b"content").expect("write");
    let to = SocketAddr::from(([192, 0, 2, 1], 9));
    let request = ControlRequest::StartTransfer(start_request("report", Path::new("report"), to));
    let sent = client(service.control_addr(), "alice").call("start", &request);
    let sent = sent.expect_err("not safe");
    assert_eq!(sent.cli_error_type(), "invalid_argument");
    assert!(sent.to_string().contains(network), "{sent}");
}

#[test]
fn damaged_records_are_reported() {
    for (file, what) in [
        (
            "state/transfers/report.json",
            "corrupt durable transfer checkpoint",
        ),
        ("state/inbox/report.json", "corrupt durable inbox record"),
        ("state/transactions.json", "corrupt transactions ledger"),
    ] {
        let dir = directory();
        let service = AtpTransferService::start(config(dir.path(), "service")).expect("start");
        service.shutdown();
        fs::write(dir.path().join("service").join(file), b"{").expect("write");
        let refused = AtpTransferService::start(config(dir.path(), "service"));
        let refused = refused.expect_err("damaged");
        assert_eq!(refused.cli_error_type(), "atp_integrity_failed");
        assert!(refused.to_string().contains(what), "{refused}");
    }
}

#[cfg(unix)]
#[test]
fn others_on_this_machine_cannot_read_the_files_of_the_service() {
    use std::os::unix::fs::PermissionsExt as _;
    let pair = with_inbox(&["report"]);
    let source = pair.file("large.bin", &content(64 * KIB));
    let mut request = pair.start_request("partial", &source);
    request.stop_after_chunks = Some(1);
    pair.start("partial", request).expect("stopped");
    let mut open = vec![
        pair.dir.path().join("sender"),
        pair.dir.path().join("receiver"),
    ];
    let mut files = 0;
    while let Some(path) = open.pop() {
        let metadata = fs::metadata(&path).expect("there");
        let mode = metadata.permissions().mode() & 0o777;
        if metadata.is_dir() {
            assert_eq!(mode, 0o700, "{}", path.display());
            let entries = fs::read_dir(&path).expect("list");
            open.extend(entries.map(|entry| entry.expect("an entry").path()));
        } else {
            assert_eq!(mode, 0o600, "{}", path.display());
            files += 1;
        }
    }
    // Four records of transfers, an entry, a ledger, a partial and a staged file.
    assert_eq!(files, 8);
}
