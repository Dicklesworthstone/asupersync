use super::*;
use socket2::{Domain, Socket, Type};
use std::net::{TcpListener, TcpStream};
use std::sync::Barrier;
use std::thread;
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(20);

fn account(label: &str, is_owner: bool) -> DiscoveryPeerAccount {
    let token = format!("the token of {label}");
    DiscoveryPeerAccount::from_public_material(label, label.as_bytes(), token, is_owner)
        .expect("an account")
}

/// A service with the owner alice and the peers bob and carol.
struct Fixture {
    dir: tempfile::TempDir,
    service: AtpDiscoveryService,
}

fn config(dir: &Path) -> DiscoveryServiceConfig {
    let mut config =
        DiscoveryServiceConfig::loopback_with_owner(dir.join("service"), account("alice", true));
    config.add_account(account("bob", false));
    config.add_account(account("carol", false));
    config
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let service = AtpDiscoveryService::start(config(dir.path())).expect("start");
        Self { dir, service }
    }

    fn client(&self, label: &str) -> AtpDiscoveryClient {
        let endpoint = self.service.addr().to_string();
        AtpDiscoveryClient::new(endpoint, label, format!("the token of {label}"))
            .with_timeout(TIMEOUT)
    }

    fn call(
        &self,
        label: &str,
        request: &DiscoveryRequest,
    ) -> Result<DiscoveryResponse, DiscoveryServiceError> {
        self.client(label).call(request)
    }

    /// A session that is driven by hand.
    fn session(&self, label: &str) -> BlockingSession {
        BlockingSession::open(&self.client(label).target, TIMEOUT).expect("a session")
    }

    /// A download of `label` that stops after its first bytes, and the number of its place. The
    /// service cannot get rid of the rest: how much a system keeps for a caller that has stopped
    /// reading differs, so this one goes through a socket that takes little.
    fn stalled_download(&self, label: &str, uri: &str) -> (BlockingSession, u64) {
        const LITTLE: usize = 16 * 1024;
        let way = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut client = self.client(label);
        client.target.endpoint = way.local_addr().expect("an address").to_string();
        let service = Socket::new(Domain::IPV4, Type::STREAM, None).expect("a socket");
        // Before it connects, for then the system does not enlarge it.
        service.set_recv_buffer_size(LITTLE).expect("little room");
        let addr = self.service.addr().into();
        service.connect(&addr).expect("connect");
        thread::spawn(move || {
            let (caller, _) = way.accept().expect("the caller");
            let service = TcpStream::from(service);
            let answers = service.try_clone().expect("a socket");
            let mut to_caller = caller.try_clone().expect("a socket");
            thread::spawn(move || io::copy(&mut answers.take(LITTLE as u64), &mut to_caller));
            // Until the caller is gone.
            let _ = io::copy(&mut &caller, &mut &service);
        });
        let mut slow = BlockingSession::open(&client.target, TIMEOUT).expect("a session");
        slow.run(async |cx, session| {
            let uri = uri.to_owned();
            let fetch = DiscoveryRequest::ResolveAndFetch { uri };
            session.send(cx, &fetch).await.expect("send");
            let header = session.receive_message(cx, TIMEOUT, MAX_ANSWER_BYTES).await;
            let _: DiscoveryResponse = header.expect("a header");
            session.send(cx, &true).await.expect("send");
        });
        let state = self.service.shared.state.lock();
        let place = state.downloads.last_key_value();
        (slow, *place.expect("a place").0)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, content).expect("write");
        path
    }

    fn inbox(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn pair_initiate(&self) -> (String, String) {
        let answer = self.call(
            "alice",
            &DiscoveryRequest::PairInitiate {
                peer_hint: Some("bob".to_owned()),
                confirmation_method: "visual".to_owned(),
                timeout_seconds: 600,
            },
        );
        match answer.expect("a pairing session") {
            DiscoveryResponse::PairInitiated {
                pairing_token,
                confirmation_phrase,
                ..
            } => (pairing_token, confirmation_phrase),
            other => panic!("{other:?}"),
        }
    }

    fn pair_confirm(
        &self,
        label: &str,
        token: &str,
        phrase: &str,
    ) -> Result<DiscoveryResponse, DiscoveryServiceError> {
        self.call(
            label,
            &DiscoveryRequest::PairConfirm {
                pairing_token: token.to_owned(),
                confirmation_phrase: phrase.to_owned(),
                display_name: None,
            },
        )
    }

    fn share(&self, path: &Path, max_downloads: u32) -> String {
        let answer = self.call("alice", &share_request(path, max_downloads));
        match answer.expect("a share") {
            DiscoveryResponse::ShareCreated { share_code, .. } => share_code,
            other => panic!("{other:?}"),
        }
    }

    fn seed(&self, path: &Path, bandwidth: u64) -> String {
        let answer = self.call(
            "alice",
            &DiscoveryRequest::SeedStart {
                source_path: path.to_owned(),
                policy: "public".to_owned(),
                ttl_seconds: 0,
                max_size_bytes: 0,
                max_bandwidth_bytes_per_sec: bandwidth,
                priority: "normal".to_owned(),
                relay_enabled: false,
                tags: Vec::new(),
            },
        );
        match answer.expect("a seed") {
            DiscoveryResponse::SeedStarted { seed_uri, .. } => seed_uri,
            other => panic!("{other:?}"),
        }
    }

    fn share_record(&self, share_code: &str) -> ShareGrantRecord {
        let state = self.service.shared.state.lock();
        state.shares[strip_share_prefix(share_code)].clone()
    }

    fn wait_for_downloads(&self, count: usize) {
        let end = Instant::now() + TIMEOUT;
        while self.service.in_flight_transfer_count() != count {
            assert!(Instant::now() < end, "never {count} downloads");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn share_request(path: &Path, max_downloads: u32) -> DiscoveryRequest {
    DiscoveryRequest::ShareCreate {
        source_path: path.to_owned(),
        expires_seconds: 600,
        max_downloads,
        policy: "open".to_owned(),
        capabilities: vec!["read".to_owned()],
        quota_bytes: 0,
        recipient_peer: None,
        destination_policy: "inbox".to_owned(),
        single_use: false,
        revocable: true,
    }
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .map(|entry| entry.expect("an entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_token_alone_does_not_pair() {
    let fixture = Fixture::new();
    let (token, phrase) = fixture.pair_initiate();
    // Three wrong ones, and the session is over, also for the right one.
    for left in ["2 attempts are left", "one attempt is left", "last attempt"] {
        let refused = fixture
            .pair_confirm("bob", &token, "amber amber amber amber")
            .expect_err("a wrong phrase");
        assert_eq!(refused.error_code(), "atp_pair_confirmation_mismatch");
        assert!(refused.to_string().contains(left), "{refused}");
    }
    let refused = fixture
        .pair_confirm("bob", &token, &phrase)
        .expect_err("the session is over");
    assert_eq!(refused.error_code(), "atp_discovery_invalid_state");
    assert!(refused.to_string().contains("'failed'"), "{refused}");
    let directory = PeerDirectory::load_json(&config(fixture.dir.path()).directory_path);
    assert!(directory.expect("the directory").peers.is_empty());

    // Control: whoever was told the phrase gets in, after one mistake as well.
    let (token, phrase) = fixture.pair_initiate();
    fixture
        .pair_confirm("bob", &token, "amber")
        .expect_err("a wrong phrase");
    fixture
        .pair_confirm("bob", &token, &phrase)
        .expect("the right phrase");
}

/// The phrase used to be the rest of a digest whose first bytes were the id of the session, and
/// what went into it can be guessed.
#[test]
fn a_pairing_token_says_nothing_about_its_phrase() {
    let fixture = Fixture::new();
    let (token, phrase) = fixture.pair_initiate();
    assert_eq!(phrase.split(' ').count(), PHRASE_LEN);
    let session_id = extract_session_id_from_token(&token).expect("an id");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a time after 1970")
        .as_secs();
    let owner = account("alice", true).peer_tag();
    for second in now - 60..=now {
        for number in 0..64 {
            let digest = Sha256::digest(format!("pair:{owner}:{second}:{number}:bob"));
            assert_ne!(session_id, format!("pair_{}", hex::encode(&digest[..8])));
        }
    }
    let (other_token, other_phrase) = fixture.pair_initiate();
    assert_ne!(token, other_token);
    assert_ne!(phrase, other_phrase);
}

#[test]
fn a_share_for_one_gives_one_file_to_twenty() {
    let fixture = Fixture::new();
    let content = vec![7; 300_000];
    let share = fixture.share(&fixture.file("notes.bin", &content), 1);
    let ready = Barrier::new(20);
    let results: Vec<_> = thread::scope(|scope| {
        let threads: Vec<_> = (0..20)
            .map(|number| {
                let (fixture, share, ready) = (&fixture, &share, &ready);
                scope.spawn(move || {
                    let client = fixture.client(if number % 2 == 0 { "bob" } else { "carol" });
                    ready.wait();
                    client.fetch_object_verified(
                        share,
                        &fixture.inbox(&format!("inbox-{number}")),
                        false,
                    )
                })
            })
            .collect();
        let results = threads.into_iter().map(|thread| thread.join());
        results.map(|result| result.expect("no panic")).collect()
    });
    let (got, refused): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    assert_eq!(got.len(), 1, "{got:?}");
    for refused in refused {
        let refused = refused.expect_err("refused");
        assert_eq!(refused.error_code(), "atp_quota_exceeded", "{refused}");
    }
    let receipt = got.into_iter().flatten().next().expect("one receipt");
    assert_eq!(fs::read(receipt.destination_path).expect("read"), content);
    let record = fixture.share_record(&share);
    assert_eq!(record.downloads_completed, 1);
    assert_eq!(record.downloads_failed, 0);
    assert_eq!(record.bytes_served_total, 300_000);
}

#[test]
fn a_download_that_fails_gives_its_place_back() {
    let fixture = Fixture::new();
    let share = fixture.share(&fixture.file("notes.bin", &vec![7; 300_000]), 1);
    let fetch = DiscoveryRequest::ResolveAndFetch { uri: share.clone() };

    // The first leaves after the header, the second in the middle of the content.
    for goes_ahead in [false, true] {
        let mut session = fixture.session("bob");
        session.run(async |cx, session| {
            session.send(cx, &fetch).await.expect("send");
            let header = session.receive_message(cx, TIMEOUT, MAX_ANSWER_BYTES).await;
            let header: DiscoveryResponse = header.expect("a header");
            assert!(matches!(header, DiscoveryResponse::FetchHeader { .. }));
            if goes_ahead {
                session.send(cx, &true).await.expect("send");
                let limits = FrameLimits {
                    message: 0,
                    data: PIECE_BYTES,
                };
                session.receive(cx, TIMEOUT, limits).await.expect("a piece");
            }
        });
        // While it runs, nobody else gets the place.
        if !goes_ahead {
            let refused = fixture
                .client("carol")
                .fetch_object_verified(&share, &fixture.inbox("early"), false)
                .expect_err("the place is taken");
            assert_eq!(refused.error_code(), "atp_quota_exceeded", "{refused}");
        }
        drop(session);
        fixture.wait_for_downloads(0);
    }
    let record = fixture.share_record(&share);
    // The second had been sent as a whole, so it can have the file.
    assert_eq!(record.downloads_completed + record.downloads_failed, 2);
    assert!(record.downloads_failed >= 1, "{record:?}");
}

/// From its last piece until its connection ended, a download counted twice: as a completed one and
/// as a running one. So the last caller that a share was for could be refused.
#[test]
fn a_download_that_is_counted_takes_no_second_place() {
    let fixture = Fixture::new();
    let content = vec![7_u8; 1000];
    let share = fixture.share(&fixture.file("notes.bin", &content), 2);
    let shared = &fixture.service.shared;
    let bob = Caller {
        account: shared.accounts.by_label["bob"].clone(),
        local: true,
    };
    let begin = || {
        let begun = shared.begin_download(&bob, &share);
        begun.map(|(_, download)| download)
    };
    let refusal = || begin().err().expect("there is no third place");

    let mut first = begin().expect("the first place");
    assert_eq!(first.next_piece().expect("the only piece"), content);
    assert_eq!(fixture.service.in_flight_transfer_count(), 1);
    assert_eq!(fixture.share_record(&share).downloads_completed, 1);

    let second = begin().expect("the second place");
    assert_eq!(refusal().error_code(), "atp_quota_exceeded");
    drop(first);
    assert_eq!(refusal().error_code(), "atp_quota_exceeded");
    // The second one failed, so its place is there again.
    drop(second);
    drop(begin().expect("the second place"));
}

#[test]
fn a_caller_that_cannot_store_the_file_does_not_use_the_share_up() {
    let fixture = Fixture::new();
    let content = b"only for you".as_slice();
    let share = fixture.share(&fixture.file("notes.txt", content), 1);
    let inbox = fixture.inbox("inbox");
    fs::create_dir(&inbox).expect("a directory");
    fs::write(inbox.join("notes.txt"), "mine").expect("write");
    let refused = fixture
        .client("bob")
        .fetch_object_verified(&share, &inbox, false)
        .expect_err("a file of this name exists");
    assert!(refused.to_string().contains("already exists"), "{refused}");
    assert_eq!(fs::read(inbox.join("notes.txt")).expect("read"), b"mine");
    fixture.wait_for_downloads(0);

    let receipt = fixture
        .client("bob")
        .fetch_object_verified(&share, &inbox, true)
        .expect("the place is still there");
    assert_eq!(receipt.bytes_received, content.len() as u64);
    assert_eq!(fs::read(inbox.join("notes.txt")).expect("read"), content);
    assert_eq!(names_in(&inbox), ["notes.txt"]);
}

/// The service gives up a caller that does not say who it is, but only after five seconds, and one
/// that has stopped reading after ten. Files that arrive before that have waited for neither, and
/// this holds on a machine of any speed.
#[test]
fn a_silent_caller_and_a_slow_one_hold_nobody_up() {
    const LARGE: usize = 8 << 20;
    let fixture = Fixture::new();
    let large = fixture.seed(&fixture.file("large.bin", &vec![1; LARGE]), 0);
    let small = fixture.seed(&fixture.file("small.bin", b"small"), 0);
    let idle = fixture.session("carol");
    let carol = fixture.client("carol");
    let overtaken = (0..5).any(|round| {
        let (slow, place) = fixture.stalled_download("bob", &large);
        let mut silent = TcpStream::connect(fixture.service.addr()).expect("connect");
        let inbox = fixture.inbox(&format!("inbox {round}"));
        let receipt = carol.fetch_object_verified(&small, &inbox, false);
        assert_eq!(receipt.expect("the small file").bytes_received, 5);
        silent.set_nonblocking(true).expect("a socket option");
        // After the greeting comes nothing yet, or the end if the service has given it up.
        let rest = silent.read_to_end(&mut Vec::new());
        let silent_waits = rest.is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock);
        // The same file as the slow one.
        let receipt = carol.fetch_object_verified(&large, &inbox, false);
        assert_eq!(receipt.expect("the file").bytes_received, LARGE as u64);
        let state = fixture.service.shared.state.lock();
        let slow_waits = state.downloads.contains_key(&place);
        drop((state, slow));
        silent_waits && slow_waits
    });
    assert!(overtaken, "each time one of the two was gone first");
    drop(idle);
}

#[test]
fn stopping_a_seed_ends_its_downloads() {
    let fixture = Fixture::new();
    // Half a minute's worth.
    let seed = fixture.seed(&fixture.file("large.bin", &vec![1; 3 << 20]), 100 << 10);
    let inbox = fixture.inbox("inbox");
    let accounting = thread::scope(|scope| {
        let fetch = scope.spawn(|| {
            let client = fixture.client("bob");
            client.fetch_object_verified(&seed, &inbox, false)
        });
        fixture.wait_for_downloads(1);
        let started = Instant::now();
        let stop = DiscoveryRequest::SeedStop {
            seed_id: seed.clone(),
        };
        let stopped = fixture.call("alice", &stop).expect("stopped");
        assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");
        assert_eq!(fixture.service.in_flight_transfer_count(), 0);
        let refused = fetch.join().expect("no panic").expect_err("withdrawn");
        assert_eq!(refused.error_code(), "atp_seed_withdrawn", "{refused}");
        match stopped {
            DiscoveryResponse::SeedStopped { accounting } => accounting,
            other => panic!("{other:?}"),
        }
    });
    assert!(accounting.background_work_stopped);
    assert_eq!(accounting.active_workers_remaining, 0);
    assert_eq!(accounting.retrievals_succeeded, 0);
    assert_eq!(accounting.retrievals_failed, 1);
    assert_eq!(names_in(&inbox), [""; 0]);
}

#[test]
fn the_downloads_of_a_seed_share_its_limit() {
    let fixture = Fixture::new();
    // One of them alone needs half a second.
    let seed = fixture.seed(&fixture.file("notes.bin", &vec![1; 64 << 10]), 128 << 10);
    let started = Instant::now();
    thread::scope(|scope| {
        for inbox in ["one", "two", "three"] {
            let (fixture, seed) = (&fixture, &seed);
            scope.spawn(move || {
                let client = fixture.client("bob");
                let fetched = client.fetch_object_verified(seed, &fixture.inbox(inbox), false);
                fetched.expect("the file");
            });
        }
    });
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1400), "{elapsed:?}");
}

#[test]
fn a_file_that_has_changed_is_not_given_out() {
    let fixture = Fixture::new();
    let path = fixture.file("notes.bin", &vec![1; 600_000]);
    let share = fixture.share(&path, 1);
    let inbox = fixture.inbox("inbox");
    let fetch = || {
        let client = fixture.client("bob");
        client.fetch_object_verified(&share, &inbox, false)
    };
    // Its last byte, a byte more, and none.
    let mut changed = vec![1; 600_000];
    changed[599_999] = 2;
    fs::write(&path, &changed).expect("write");
    let refused = fetch().expect_err("another content");
    assert_eq!(refused.error_code(), "atp_integrity_failed", "{refused}");
    fs::write(&path, vec![1; 600_001]).expect("write");
    let refused = fetch().expect_err("another length");
    assert_eq!(refused.error_code(), "atp_integrity_failed", "{refused}");
    assert_eq!(names_in(&inbox), [""; 0]);

    fs::write(&path, vec![1; 600_000]).expect("write");
    fetch().expect("the shared content again, and the place was not used up");
}

#[test]
fn a_file_name_is_one_name() {
    for good in ["a", ".a", "a b.txt", "a..b", "ä"] {
        assert!(is_safe_single_filename(good), "{good}");
    }
    let long = "a".repeat(256);
    for bad in ["", ".", "..", "/a", "a/", "a/.", "./a", "a/b", "a\0", &long] {
        assert!(!is_safe_single_filename(bad), "{bad:?}");
    }
}

#[test]
fn only_the_owner_on_this_machine_names_files() {
    let fixture = Fixture::new();
    let path = fixture.file("notes.txt", b"notes");
    let shared = &fixture.service.shared;
    let share = |label: &str, local: bool| {
        let caller = Caller {
            account: account(label, label == "alice"),
            local,
        };
        shared.share_create(
            &caller,
            path.clone(),
            600,
            1,
            "open".to_owned(),
            Vec::new(),
            0,
            None,
            "inbox".to_owned(),
            false,
            true,
        )
    };
    for (label, local) in [("alice", false), ("bob", true), ("bob", false)] {
        let refused = share(label, local).expect_err("refused");
        assert_eq!(refused.error_code(), "atp_discovery_forbidden", "{refused}");
    }
    share("alice", true).expect("the owner, from here");
}

#[test]
fn a_peer_sees_only_the_pairing_sessions_it_confirmed() {
    let fixture = Fixture::new();
    let (token, phrase) = fixture.pair_initiate();
    fixture.pair_initiate();
    let sessions = |label: &str| match fixture
        .call(label, &DiscoveryRequest::PairList { detailed: false })
        .expect("a list")
    {
        DiscoveryResponse::PairListed { sessions, .. } => sessions,
        other => panic!("{other:?}"),
    };
    assert_eq!(sessions("bob"), []);
    fixture
        .pair_confirm("bob", &token, &phrase)
        .expect("the right phrase");
    assert_eq!(sessions("bob").len(), 1);
    assert_eq!(sessions("carol"), []);
    assert_eq!(sessions("alice").len(), 2);
}

#[test]
fn a_request_that_does_not_fit_leaves_the_session_usable() {
    let fixture = Fixture::new();
    fixture.session("bob").run(async |cx, session| {
        for (request, code) in [
            (serde_json::json!({"op": "no_such"}), "invalid_argument"),
            (
                serde_json::json!({"op": "seed_inspect", "seed_id": "seed_x"}),
                "atp_discovery_not_found",
            ),
        ] {
            session.send(cx, &request).await.expect("send");
            let answer = session.receive_message(cx, TIMEOUT, MAX_ANSWER_BYTES).await;
            match answer.expect("an answer") {
                DiscoveryResponse::Error(error) => assert_eq!(error.error_code(), code),
                other => panic!("{other:?}"),
            }
        }
    });
}

#[test]
fn a_restarted_service_knows_its_shares_and_seeds() {
    let mut fixture = Fixture::new();
    let path = fixture.file("notes.txt", b"notes");
    let share = fixture.share(&path, 2);
    let seed = fixture.seed(&path, 0);
    let fetch = |fixture: &Fixture, uri: &str, inbox: &str| {
        let client = fixture.client("bob");
        client.fetch_object_verified(uri, &fixture.inbox(inbox), false)
    };
    fetch(&fixture, &share, "one").expect("the first of two");
    fixture.service.stop();
    fixture.service = AtpDiscoveryService::start(config(fixture.dir.path())).expect("start again");
    assert_eq!(fixture.service.active_seed_worker_count(), 1);
    fetch(&fixture, &seed, "two").expect("the seed");
    fetch(&fixture, &share, "three").expect("the second of two");
    let refused = fetch(&fixture, &share, "four").expect_err("there is no third");
    assert_eq!(refused.error_code(), "atp_quota_exceeded", "{refused}");
}

#[cfg(unix)]
#[test]
fn others_on_this_machine_cannot_read_the_state() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new();
    fixture.pair_initiate();
    let state = fixture.dir.path().join("service/state");
    let mode = |path: &Path| fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&state.join(PAIRINGS_FILE)), 0o600);
}

#[test]
fn a_service_starts_only_where_it_is_safe() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut on_the_network = config(dir.path());
    on_the_network.listen = SocketAddr::from(([0, 0, 0, 0], 0));
    let mut without_a_token = config(dir.path());
    without_a_token.accounts[1].auth_token.clear();
    let mut twice = config(dir.path());
    twice.add_account(account("bob", false));
    let mut without_an_owner = config(dir.path());
    without_an_owner.accounts.remove(0);
    for (config, why) in [
        (on_the_network, "not a loopback address"),
        (without_a_token, "its token is empty"),
        (twice, "used twice"),
        (without_an_owner, "at least one owner"),
    ] {
        let refused = AtpDiscoveryService::start(config).expect_err(why);
        assert_eq!(refused.error_code(), "invalid_argument");
        assert!(refused.to_string().contains(why), "{refused}");
    }
}
