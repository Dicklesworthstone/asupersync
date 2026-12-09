//! Scripted native Redis Cluster journeys; no external Redis installation.

#![allow(clippy::pedantic, clippy::nursery)]

use super::*;
use crate::runtime::{RootDrainOutcome, RuntimeBuilder};
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

fn native<F, Fut, T>(work: F) -> T
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let task = runtime.handle().spawn(async move { work(Cx::current().unwrap()).await });
    let result = runtime.block_on(task);
    let drained = runtime.shutdown_drained(Duration::from_secs(3));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
    result
}

struct Peer {
    stream: TcpStream,
    buffered: Vec<u8>,
}

impl Peer {
    fn accept(listener: &TcpListener) -> Self {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "client did not connect to scripted peer");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        Self { stream, buffered: Vec::new() }
    }

    fn command(&mut self) -> Vec<Vec<u8>> {
        let mut bytes = [0; 1024];
        loop {
            if let Some((value, consumed)) = RespValue::try_decode(&self.buffered).unwrap() {
                self.buffered.drain(..consumed);
                let RespValue::Array(Some(values)) = value else {
                    panic!("expected a command array");
                };
                return values.into_iter().map(|value| {
                    let RespValue::BulkString(Some(value)) = value else {
                        panic!("expected a binary-safe command argument");
                    };
                    value
                }).collect();
            }
            let length = self.stream.read(&mut bytes).expect("read scripted command");
            assert_ne!(length, 0, "client closed before command completed");
            self.buffered.extend_from_slice(&bytes[..length]);
        }
    }

    fn expect(&mut self, expected: &[&[u8]]) {
        let actual = self.command();
        assert_eq!(actual.iter().map(Vec::as_slice).collect::<Vec<_>>(), expected);
    }

    fn reply(&mut self, response: RespValue) {
        self.stream.write_all(&response.encode()).unwrap();
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    fn hello(&mut self) {
        self.expect(&[b"HELLO", b"3"]);
        self.reply(RespValue::Map(vec![(
            RespValue::SimpleString("proto".into()), RespValue::Integer(3),
        )]));
    }

    fn topology(&mut self, ranges: &[(u16, u16, Option<&str>, u16)]) {
        self.expect(&[b"CLUSTER", b"SLOTS"]);
        self.reply(topology(ranges));
    }

    fn closed(&mut self) -> bool {
        let mut byte = [0];
        match self.stream.read(&mut byte) {
            Ok(0) => true,
            Err(error) => matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted),
            Ok(_) => false,
        }
    }
}

fn topology(ranges: &[(u16, u16, Option<&str>, u16)]) -> RespValue {
    RespValue::Array(Some(ranges.iter().map(|(start, end, host, port)| {
        RespValue::Array(Some(vec![
            RespValue::Integer(i64::from(*start)),
            RespValue::Integer(i64::from(*end)),
            RespValue::Array(Some(vec![
                RespValue::BulkString(host.map(|name| name.as_bytes().to_vec())),
                RespValue::Integer(i64::from(*port)),
            ])),
        ]))
    }).collect()))
}

fn config(address: SocketAddr) -> RedisConfig {
    RedisConfig { host: address.ip().to_string(), port: address.port(), ..RedisConfig::default() }
}

fn client_without_io(config: RedisConfig, options: RedisClusterOptions) -> RedisCluster {
    let seed = Endpoint::new(&config.host, config.port).unwrap();
    let pool = Arc::new(RedisClient::from_config(config.clone(), options.pool_config.clone()));
    RedisCluster {
        config, seed: seed.clone(), options,
        state: parking_lot::Mutex::new(ClusterState {
            slots: Vec::new(), nodes: HashMap::from([(Arc::new(seed), pool)]),
        }),
    }
}

fn pool_stats(cluster: &RedisCluster, address: SocketAddr) -> crate::sync::PoolStats {
    let endpoint = Endpoint::new(&address.ip().to_string(), address.port()).unwrap();
    let client = Arc::clone(cluster.state.lock().nodes.get(&endpoint).unwrap());
    client.pool_stats()
}

#[test]
fn cluster_hash_slots_match_independent_crc16_vectors_and_first_brace_rules() {
    // CRC16/XMODEM vectors independently calculated with binascii.crc_hqx;
    // user1000 and its tagged form are Redis Cluster specification examples.
    let vectors: &[(&[u8], u16)] = &[
        (b"", 0), (b"foo", 12182), (b"bar", 5061), (b"123456789", 0x31c3),
        (b"a{}{b}", 15033), (b"a{{b}}", 6215), (b"{b", 6215),
        (b"user1000", 3443), (b"{user1000}.following", 3443),
        (b"\0\xff{\x80}\0", 4488),
    ];
    for &(key, expected) in vectors {
        assert_eq!(redis_cluster_slot(key), expected, "key={key:?}");
    }
}

#[test]
fn cluster_command_admission_checks_all_keys_and_refuses_stateful_workflows() {
    let one: &[&[u8]] = &[b"{x}:a"];
    let two: &[&[u8]] = &[b"{x}:a", b"{x}:b"];
    assert!(validate_command_keys(one, &[b"GET", b"{x}:a"]).is_ok());
    assert!(validate_command_keys(two, &[b"MGET", b"{x}:a", b"{x}:b"]).is_ok());
    assert!(validate_command_keys(two, &[b"MSET", b"{x}:a", b"one", b"{x}:b", b"two"]).is_ok());
    assert!(validate_command_keys(two, &[b"SINTERSTORE", b"{x}:a", b"{x}:b"]).is_ok());
    assert!(validate_command_keys(two, &[b"LMOVE", b"{x}:a", b"{x}:b", b"LEFT", b"RIGHT"]).is_ok());
    assert!(validate_command_keys(one, &[b"MGET", b"{x}:a", b"{x}:b"]).is_err());
    assert!(validate_command_keys(one, &[b"GET", b"different"]).is_err());
    assert!(validate_command_keys(two, &[b"MSET", b"{x}:a", b"one", b"{x}:b"]).is_err());
    assert!(validate_command_keys(&[b"foo", b"bar"], &[b"DEL", b"foo", b"bar"]).is_err());
    assert!(validate_command_keys(&[], &[b"GET"]).is_err());
    for name in [
        "MULTI", "EXEC", "DISCARD", "WATCH", "UNWATCH", "SUBSCRIBE", "PSUBSCRIBE",
        "SSUBSCRIBE", "UNSUBSCRIBE", "CLIENT", "HELLO", "AUTH", "SELECT", "RESET",
        "ASKING", "READONLY", "MONITOR", "SYNC", "PSYNC", "QUIT", "BLPOP", "BRPOP",
        "BLMOVE", "XREAD", "XREADGROUP", "EVAL", "EVALSHA", "FCALL", "SORT", "COPY",
        "GEORADIUS", "MIGRATE", "CLUSTER", "DEBUG", "MYMODULE.COMMAND",
    ] {
        assert!(validate_command_keys(one, &[name.as_bytes(), b"{x}:a"]).is_err(), "{name}");
    }
}

#[test]
fn cluster_endpoint_validation_rejects_paths_credentials_ambiguous_ips_and_ports() {
    for host in [
        "", "?", "/tmp/redis.sock", "../redis", "unix:///tmp/redis", "C:\\redis",
        "name:6379", "user:secret@host", "host\n", "host name", "[host]", "[127.0.0.1]",
        "0177.0.0.1", "127.1", "0x7f.1", "2130706433", "127.0.0.999", "[fe80::1%lo]",
    ] {
        assert!(Endpoint::new(host, 6379).is_err(), "accepted {host:?}");
    }
    assert!(Endpoint::new("example.com", 0).is_err());
    assert!(Endpoint::new(&"x".repeat(254), 6379).is_err());
    assert_eq!(Endpoint::new("REDIS.Example.", 6379).unwrap().host, "redis.example");
    assert_eq!(Endpoint::new("[2001:0db8::1]", 6379).unwrap().host, "2001:db8::1");
    let source = Endpoint::new("seed.example", 7000).unwrap();
    for address in ["host:+6379", "host:0", "host:65536", "host:6379/x", "host:1:6379"] {
        assert!(Endpoint::redirected(address, &source).is_err(), "accepted {address}");
    }
    assert_eq!(Endpoint::redirected(":7001", &source).unwrap(), Endpoint::new("seed.example", 7001).unwrap());
}

#[test]
fn cluster_redirect_parser_requires_matching_slot_and_exact_fields() {
    let source = Endpoint::new("seed.example", 7000).unwrap();
    assert!(parse_cluster_redirect("WRONGTYPE wrong kind", 12182, &source).unwrap().is_none());
    let moved = parse_cluster_redirect("MOVED 12182 :7001", 12182, &source).unwrap().unwrap();
    assert!(!moved.asking);
    assert_eq!(moved.endpoint, Endpoint::new("seed.example", 7001).unwrap());
    let ask = parse_cluster_redirect("ASK 12182 [::1]:7002", 12182, &source).unwrap().unwrap();
    assert!(ask.asking);
    for reply in [
        "MOVED 16384 host:7000", "MOVED 12181 host:7000", "ASK 12182", "MOVED x host:7000",
        "MOVED 12182 host:7000 extra", "MOVED 12182 /tmp/redis:7000", "MOVED 12182 ?:7000",
    ] {
        assert!(parse_cluster_redirect(reply, 12182, &source).is_err(), "{reply}");
    }
}

#[test]
fn cluster_peer_authorization_protects_auth_and_tls_client_identity_before_cache_mutation() {
    let peer = Endpoint::new("peer.example", 7001).unwrap();
    let mut cfg = RedisConfig { host: "seed.example".into(), port: 7000, password: Some("secret".into()), ..RedisConfig::default() };
    let allowed = RedisClusterOptions::new().allow_node("peer.example", 7001).unwrap();
    let plain = client_without_io(cfg.clone(), allowed.clone());
    assert!(plain.validate_peer(&peer).is_err(), "allowlist must not enable plaintext AUTH fanout");
    assert!(plain.validate_peer(&plain.seed).is_ok());
    cfg.use_tls = true;
    let tls = client_without_io(cfg.clone(), RedisClusterOptions::new());
    let response = topology(&[(0, 16383, Some("peer.example"), 7001)]);
    assert!(tls.parse_topology(&response, &tls.seed).is_err());
    assert_eq!(tls.cached_node_count(), 1);
    assert!(tls.state.lock().slots.is_empty());
    let authorized = client_without_io(cfg.clone(), allowed.clone());
    assert!(authorized.validate_peer(&peer).is_ok());
    cfg.password = None;
    let mtls = client_without_io(cfg, RedisClusterOptions::new());
    assert!(mtls.validate_peer(&peer).is_err(), "TLS-only config may carry client-certificate identity");
    for options in [
        RedisClusterOptions::new().with_max_nodes(0),
        RedisClusterOptions::new().with_max_nodes(16385),
        RedisClusterOptions::new().with_max_redirects(33),
        RedisClusterOptions::new().with_pool_config(PoolConfig::with_max_size(0)),
        RedisClusterOptions::new().with_pool_config(PoolConfig::with_max_size(usize::MAX)),
    ] {
        assert!(options.validate().is_err());
    }
}

#[test]
fn cluster_native_routes_proactively_and_reuses_each_primary_connection() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let owner = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner_addr = owner.local_addr().unwrap();
    let seed_server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.hello();
        peer.topology(&[(0, 8191, None, seed_addr.port()), (8192, 16383, Some("127.0.0.1"), owner_addr.port())]);
        for _ in 0..2 {
            peer.expect(&[b"GET", b"bar"]);
            peer.raw(b"$4\r\nseed\r\n");
        }
    });
    let owner_server = thread::spawn(move || {
        let mut peer = Peer::accept(&owner);
        peer.hello();
        for _ in 0..2 {
            peer.expect(&[b"GET", b"foo"]);
            peer.raw(b"$5\r\nowner\r\n");
        }
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_config(&cx, config(seed_addr)).await.unwrap();
        assert_eq!(cluster.cached_node_count(), 2);
        assert_eq!(cluster.slot_owner(12182).unwrap().1, owner_addr.port());
        for _ in 0..2 {
            assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap().as_bytes(), Some(b"owner".as_slice()));
        }
        for _ in 0..2 {
            assert_eq!(cluster.cmd_for_key(&cx, "bar", &["GET", "bar"]).await.unwrap().as_bytes(), Some(b"seed".as_slice()));
        }
        let stats = pool_stats(&cluster, owner_addr);
        assert_eq!((stats.total, stats.idle, stats.active, stats.total_acquisitions), (1, 1, 0, 2));
        assert_eq!(pool_stats(&cluster, seed_addr).total_acquisitions, 3);
    });
    seed_server.join().unwrap();
    owner_server.join().unwrap();
}

#[test]
fn cluster_native_moved_updates_one_slot_while_asking_is_one_shot_on_the_same_lease() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let owner = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner_addr = owner.local_addr().unwrap();
    let seed_server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.hello();
        peer.topology(&[(0, 16383, None, seed_addr.port())]);
        peer.expect(&[b"GET", b"foo"]);
        peer.raw(format!("-MOVED 12182 :{}\r\n", owner_addr.port()).as_bytes());
        peer.expect(&[b"GET", b"bar"]);
        peer.raw(format!("-ASK 5061 {owner_addr}\r\n").as_bytes());
        peer.expect(&[b"GET", b"bar"]);
        peer.raw(b"+original-owner\r\n");
    });
    let owner_server = thread::spawn(move || {
        let mut peer = Peer::accept(&owner);
        peer.hello();
        for _ in 0..2 {
            peer.expect(&[b"GET", b"foo"]);
            peer.raw(b"+moved-owner\r\n");
        }
        peer.expect(&[b"ASKING"]);
        peer.raw(b"+OK\r\n");
        peer.expect(&[b"GET", b"bar"]);
        peer.raw(b"+temporary-owner\r\n");
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_config(&cx, config(seed_addr)).await.unwrap();
        for _ in 0..2 {
            assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap(), RespValue::SimpleString("moved-owner".into()));
        }
        assert_eq!(cluster.slot_owner(12182).unwrap().1, owner_addr.port());
        assert_eq!(cluster.slot_owner(12181).unwrap().1, seed_addr.port());
        assert_eq!(cluster.cmd_for_key(&cx, "bar", &["GET", "bar"]).await.unwrap(), RespValue::SimpleString("temporary-owner".into()));
        assert_eq!(cluster.slot_owner(5061).unwrap().1, seed_addr.port());
        assert_eq!(cluster.cmd_for_key(&cx, "bar", &["GET", "bar"]).await.unwrap(), RespValue::SimpleString("original-owner".into()));
        assert_eq!(pool_stats(&cluster, owner_addr).total_acquisitions, 3);
        assert_eq!(cluster.cached_node_count(), 2);
    });
    seed_server.join().unwrap();
    owner_server.join().unwrap();
}

#[test]
fn cluster_native_rejected_refresh_preserves_topology_and_node_budget_atomically() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let owner = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner_addr = owner.local_addr().unwrap();
    let seed_server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.hello();
        peer.topology(&[(0, 16383, None, seed_addr.port())]);
        peer.topology(&[(0, 8192, None, seed_addr.port()), (8192, 16383, None, owner_addr.port())]);
        peer.topology(&[(0, 8191, None, owner_addr.port())]);
        peer.topology(&[(0, 16383, Some("/tmp/redis.sock"), owner_addr.port())]);
        peer.topology(&[(0, 16383, Some("127.0.0.1"), 0)]);
        peer.topology(&[(0, 8191, None, owner_addr.port()), (8192, 16383, Some("other.example"), 7000)]);
        peer.topology(&[(0, 8191, None, seed_addr.port()), (8192, 16383, None, owner_addr.port())]);
    });
    let owner_server = thread::spawn(move || {
        let mut peer = Peer::accept(&owner);
        peer.hello();
        peer.expect(&[b"GET", b"foo"]);
        peer.raw(b"+new-owner\r\n");
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_options(&cx, config(seed_addr), RedisClusterOptions::new().with_max_nodes(2)).await.unwrap();
        for _ in 0..5 {
            assert!(matches!(cluster.refresh_slots(&cx).await, Err(RedisError::Protocol(_))));
            assert_eq!(cluster.cached_node_count(), 1);
            assert_eq!(cluster.slot_owner(0).unwrap().1, seed_addr.port());
            assert_eq!(cluster.slot_owner(16383).unwrap().1, seed_addr.port());
        }
        cluster.refresh_slots(&cx).await.unwrap();
        assert_eq!(cluster.cached_node_count(), 2);
        assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap(), RespValue::SimpleString("new-owner".into()));
    });
    seed_server.join().unwrap();
    owner_server.join().unwrap();
}

#[test]
fn cluster_native_refresh_falls_back_after_dead_seed_cached_socket_and_fresh_dial() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let owner = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner_addr = owner.local_addr().unwrap();
    let (closed_tx, closed_rx) = mpsc::channel();
    let seed_server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.hello();
        peer.topology(&[(0, 16383, None, owner_addr.port())]);
        drop(peer);
        drop(seed);
        closed_tx.send(()).unwrap();
    });
    let owner_server = thread::spawn(move || {
        let mut peer = Peer::accept(&owner);
        peer.hello();
        closed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..2 {
            peer.topology(&[(0, 16383, None, owner_addr.port())]);
        }
        peer.expect(&[b"GET", b"foo"]);
        peer.raw(b"+live\r\n");
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_config(&cx, config(seed_addr)).await.unwrap();
        cluster.refresh_slots(&cx).await.unwrap();
        assert_eq!(pool_stats(&cluster, seed_addr).total, 0);
        // This time there is no cached seed transport: its factory's typed
        // TCP connection-refused error must permit trying the known owner.
        cluster.refresh_slots(&cx).await.unwrap();
        assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap(), RespValue::SimpleString("live".into()));
        assert_eq!(pool_stats(&cluster, owner_addr).total_acquisitions, 3);
    });
    seed_server.join().unwrap();
    owner_server.join().unwrap();
}

#[test]
fn cluster_native_redirect_limit_and_local_command_admission_send_no_partial_work() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.hello();
        peer.topology(&[(0, 16383, None, seed_addr.port())]);
        // Local validation failures must not precede these exact commands.
        peer.expect(&[b"MSET", b"{x}:a", b"one", b"{x}:b", b"two"]);
        peer.raw(b"+OK\r\n");
        for _ in 0..3 {
            peer.expect(&[b"GET", b"foo"]);
            peer.raw(format!("-MOVED 12182 {seed_addr}\r\n").as_bytes());
        }
        peer.expect(&[b"GET", b"bar"]);
        peer.raw(b"+synchronized\r\n");
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_options(&cx, config(seed_addr), RedisClusterOptions::new().with_max_redirects(2)).await.unwrap();
        assert!(cluster.cmd_for_keys(&cx, &["foo", "bar"], &["DEL", "foo", "bar"]).await.is_err());
        assert!(cluster.cmd_for_key(&cx, "foo", &["MULTI"]).await.is_err());
        assert!(cluster.cmd_for_key(&cx, "{x}:a", &["MGET", "{x}:a", "{x}:b"]).await.is_err());
        assert!(cluster.cmd_for_keys(&cx, &["{x}:a", "{x}:b"], &["MSET", "{x}:a", "one", "{x}:b", "two"]).await.unwrap().is_ok());
        assert!(matches!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await, Err(RedisError::Protocol(message)) if message.contains("redirect limit")));
        assert_eq!(cluster.cached_node_count(), 1);
        assert_eq!(cluster.cmd_for_key(&cx, "bar", &["GET", "bar"]).await.unwrap(), RespValue::SimpleString("synchronized".into()));
    });
    server.join().unwrap();
}

#[test]
fn cluster_native_uncertain_write_is_not_retried_and_its_transport_is_discarded() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut first = Peer::accept(&seed);
        first.hello();
        first.topology(&[(0, 16383, None, seed_addr.port())]);
        first.expect(&[b"SET", b"foo", b"side-effect"]);
        // The server consumed a write but never acknowledges its outcome.
        drop(first);
        let mut replacement = Peer::accept(&seed);
        replacement.hello();
        replacement.expect(&[b"GET", b"foo"]);
        replacement.raw(b"+after-uncertain-write\r\n");
    });
    native(move |cx| async move {
        let cluster = RedisCluster::connect_with_config(&cx, config(seed_addr)).await.unwrap();
        assert!(matches!(cluster.cmd_for_key(&cx, "foo", &["SET", "foo", "side-effect"]).await, Err(RedisError::Io(_))));
        let stats = pool_stats(&cluster, seed_addr);
        assert_eq!((stats.total, stats.active, stats.waiters), (0, 0, 0));
        assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap(), RespValue::SimpleString("after-uncertain-write".into()));
    });
    server.join().unwrap();
}

#[test]
fn cluster_native_redirect_cannot_forward_seed_credentials_to_another_plaintext_peer() {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let target_stop = Arc::clone(&stop);
    let target_server = thread::spawn(move || {
        target.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !target_stop.load(Ordering::Acquire) && Instant::now() < deadline {
            match target.accept() {
                Ok((mut stream, _)) => {
                    // A regression gets a terminal reply instead of hanging
                    // the native task on an unserviced credential receiver.
                    stream.set_nonblocking(false).unwrap();
                    stream.write_all(b"-WRONGPASS unauthorized peer\r\n").unwrap();
                    return true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("unauthorized peer accept: {error}"),
            }
        }
        false
    });
    let seed_server = thread::spawn(move || {
        let mut peer = Peer::accept(&seed);
        peer.expect(&[b"HELLO", b"3", b"AUTH", b"default", b"seed-secret"]);
        peer.reply(RespValue::Map(vec![]));
        peer.topology(&[(0, 16383, None, seed_addr.port())]);
        peer.expect(&[b"GET", b"foo"]);
        peer.raw(format!("-MOVED 12182 {target_addr}\r\n").as_bytes());
        peer.expect(&[b"GET", b"bar"]);
        peer.raw(b"+seed-still-usable\r\n");
    });
    native(move |cx| async move {
        let mut cfg = config(seed_addr);
        cfg.password = Some("seed-secret".into());
        let cluster = RedisCluster::connect_with_config(&cx, cfg).await.unwrap();
        assert!(matches!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await,
            Err(RedisError::Protocol(message)) if message.contains("plaintext credential")));
        assert_eq!(cluster.cached_node_count(), 1);
        assert_eq!(cluster.slot_owner(12182).unwrap().1, seed_addr.port());
        assert_eq!(cluster.cmd_for_key(&cx, "bar", &["GET", "bar"]).await.unwrap(), RespValue::SimpleString("seed-still-usable".into()));
    });
    stop.store(true, Ordering::Release);
    seed_server.join().unwrap();
    assert!(!target_server.join().unwrap(), "unauthorized target received a TCP connection");
}

#[derive(Clone, Copy, Debug)]
enum ParkedExchange {
    Direct,
    Moved,
    Asking,
    AskedCommand,
}

impl ParkedExchange {
    fn is_ask(self) -> bool {
        matches!(self, Self::Asking | Self::AskedCommand)
    }
}

fn native_cluster_interruption(workers: usize, cancel_driver: bool, drop_future: bool, stage: ParkedExchange) {
    let seed = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed.local_addr().unwrap();
    let target = (!matches!(stage, ParkedExchange::Direct))
        .then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    let affected_addr = target.as_ref().map_or(seed_addr, |listener| listener.local_addr().unwrap());
    let (requested_tx, requested_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (listener, mut peer, seed_worker) = if let Some(target) = target {
            let mut seed_peer = Peer::accept(&seed);
            seed_peer.hello();
            seed_peer.topology(&[(0, 16383, None, seed_addr.port())]);
            seed_peer.expect(&[b"GET", b"foo"]);
            let kind = if stage.is_ask() { "ASK" } else { "MOVED" };
            seed_peer.raw(format!("-{kind} 12182 {affected_addr}\r\n").as_bytes());
            let worker = if stage.is_ask() {
                Some(thread::spawn(move || {
                    // ASK leaves the original slot owner in place: a later
                    // caller repeats the refusal on this same seed socket.
                    seed_peer.expect(&[b"GET", b"foo"]);
                    seed_peer.raw(format!("-ASK 12182 {affected_addr}\r\n").as_bytes());
                }))
            } else {
                drop(seed_peer);
                None
            };
            let mut peer = Peer::accept(&target);
            peer.hello();
            (target, peer, worker)
        } else {
            let mut peer = Peer::accept(&seed);
            peer.hello();
            peer.topology(&[(0, 16383, None, seed_addr.port())]);
            (seed, peer, None)
        };
        if stage.is_ask() {
            peer.expect(&[b"ASKING"]);
            if matches!(stage, ParkedExchange::AskedCommand) {
                peer.raw(b"+OK\r\n");
                peer.expect(&[b"GET", b"foo"]);
            }
        } else {
            peer.expect(&[b"GET", b"foo"]);
        }
        requested_tx.send(()).unwrap();
        // No socket reply can rescue a missing cancel wake. The controller
        // opens this gate only after capturing the interruption result.
        release_rx.recv_timeout(Duration::from_secs(8)).unwrap();
        let closed = peer.closed();
        closed_tx.send(closed).unwrap();
        drop(peer);
        let mut replacement = Peer::accept(&listener);
        replacement.hello();
        if stage.is_ask() {
            replacement.expect(&[b"ASKING"]);
            replacement.raw(b"+OK\r\n");
        }
        replacement.expect(&[b"GET", b"foo"]);
        replacement.raw(b"+fresh-connection\r\n");
        if let Some(worker) = seed_worker {
            worker.join().unwrap();
        }
    });

    let builder = if workers == 0 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    let runtime = builder.build().unwrap();
    let caller = runtime.request_cx_with_budget(crate::types::Budget::INFINITE);
    let probe = Arc::new(AtomicBool::new(false));
    let drop_requested = Arc::new(AtomicBool::new(false));
    let retire = Arc::new(AtomicBool::new(false));
    let retirement = Arc::new(crate::sync::Notify::new());
    let task_probe = Arc::clone(&probe);
    let task_drop = Arc::clone(&drop_requested);
    let task_retire = Arc::clone(&retire);
    let task_retirement = Arc::clone(&retirement);
    let (control_tx, control_rx) = mpsc::channel();
    let (parked_tx, parked_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let task = runtime.handle().spawn(async move {
        let driver = Cx::current().unwrap();
        assert_ne!(caller.task_id(), driver.task_id());
        let cluster = RedisCluster::connect_with_options(
            &driver, config(seed_addr),
            RedisClusterOptions::new().with_pool_config(PoolConfig::with_max_size(1)),
        ).await.unwrap();
        let caller_before = caller.inner.read().cancel_waker_registrations.len();
        let driver_before = driver.inner.read().cancel_waker_registrations.len();
        let result = {
            let work = cluster.cmd_for_key(&caller, "foo", &["GET", "foo"]);
            let mut work = std::pin::pin!(work);
            let mut control_tx = Some(control_tx);
            std::future::poll_fn(|task_cx| {
                if let Some(sender) = control_tx.take() {
                    sender.send((caller.clone(), driver.clone(), task_cx.waker().clone())).unwrap();
                }
                if task_drop.load(Ordering::Acquire) {
                    return Poll::Ready(None);
                }
                let result = work.as_mut().poll(task_cx);
                if result.is_pending() && task_probe.swap(false, Ordering::AcqRel) {
                    parked_tx.send(()).unwrap();
                }
                result.map(Some)
            }).await
        };
        let expected = if drop_future {
            result.is_none()
        } else {
            matches!(result, Some(Err(RedisError::Cancelled)))
        };
        let registrations_retired = caller_before == caller.inner.read().cancel_waker_registrations.len()
            && driver_before == driver.inner.read().cancel_waker_registrations.len();
        let other_live = if cancel_driver {
            caller.checkpoint().is_ok()
        } else {
            driver.checkpoint().is_ok()
        };
        let stats = pool_stats(&cluster, affected_addr);
        done_tx.send((expected, registrations_retired, other_live, stats)).unwrap();
        // Retain the public cluster and every cached pool while the peer
        // proves shutdown. Whole-client Drop cannot satisfy this oracle.
        task_retirement.wait_until(|| task_retire.load(Ordering::Acquire)).await;
        cluster
    });
    let controller = thread::spawn(move || {
        let (caller, driver, waker) = control_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let requested = requested_rx.recv_timeout(Duration::from_secs(5));
        if requested.is_ok() {
            probe.store(true, Ordering::Release);
            waker.wake_by_ref();
        }
        let parked = parked_rx.recv_timeout(Duration::from_secs(5));
        if parked.is_ok() {
            if drop_future {
                drop_requested.store(true, Ordering::Release);
                waker.wake_by_ref();
            } else {
                let owner = if cancel_driver { &driver } else { &caller };
                owner.cancel_with(crate::types::CancelKind::User, Some("Redis Cluster parked exchange"));
            }
        }
        let done = done_rx.recv_timeout(Duration::from_secs(2));
        let _ = release_tx.send(());
        let closed = closed_rx.recv_timeout(Duration::from_secs(6));
        retire.store(true, Ordering::Release);
        retirement.notify_waiters();
        (requested, parked, done, closed)
    });
    let cluster = runtime.block_on(task);
    let replacement = runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        assert_eq!(cluster.cmd_for_key(&cx, "foo", &["GET", "foo"]).await.unwrap(), RespValue::SimpleString("fresh-connection".into()));
        let stats = pool_stats(&cluster, affected_addr);
        assert_eq!((stats.total, stats.idle, stats.active, stats.waiters), (1, 1, 0, 0));
    });
    runtime.block_on(replacement);
    let (requested, parked, done, closed) = controller.join().unwrap();
    server.join().unwrap();
    let drained = runtime.shutdown_drained(Duration::from_secs(3));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
    assert!(requested.is_ok() && parked.is_ok(), "stage={stage:?} requested={requested:?} parked={parked:?}");
    let (expected, registrations_retired, other_live, stats) = done.unwrap();
    assert!(expected && registrations_retired && other_live,
        "stage={stage:?} workers={workers} driver={cancel_driver} drop={drop_future}: result={expected} registrations={registrations_retired} other={other_live}");
    assert_eq!((stats.total, stats.active, stats.waiters), (0, 0, 0), "dirty lease retained: {stats:?}");
    assert!(closed.unwrap(), "interrupted socket remained live with its cluster owner retained");
}

#[test]
fn cluster_native_parked_owner_driver_and_drop_interruptions_evict_dirty_leases() {
    for workers in [0, 2] {
        for stage in [ParkedExchange::Direct, ParkedExchange::Moved, ParkedExchange::Asking, ParkedExchange::AskedCommand] {
            native_cluster_interruption(workers, false, false, stage);
            native_cluster_interruption(workers, true, false, stage);
            native_cluster_interruption(workers, false, true, stage);
        }
    }
}
