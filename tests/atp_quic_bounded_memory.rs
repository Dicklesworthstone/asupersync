//! What the receiver of an ATP transfer over QUIC holds in memory, over real loopback UDP
//! (br-asupersync-bi2462.353).
//!
//! The receiver and the sender are processes of their own, so a number belongs to one side. The proof
//! compares: with a file four times as large and a disk that stands still three times as long, the
//! receiver still grows by no more than the symbols it lets wait and a fixed allowance.
//!
//! How many symbols arrive while the disk stands still depends on the socket buffers that the
//! system allows. So this test does not show on every machine that the limit for them matters.
//! `waiting_symbols_stay_within_their_bytes_over_real_udp` in the library does: it fills the queue
//! in rounds of a fixed size, with the limit and without one.

#![cfg(all(feature = "tls", feature = "test-internals"))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use asupersync::cx::Cx;
use asupersync::net::atp::transport_quic::native_link::{
    QuicClientTls, QuicServerTls, bind_server_endpoint, receive_on_endpoint,
    set_receiver_staging_stalls_for_testing, set_receiver_waiting_symbol_limit_for_testing,
};
use asupersync::net::atp::transport_quic::{QuicConfig, send_path};
use asupersync::net::quic_native::handshake_driver::{ATP_QUIC_ALPN, client_config, server_config};
use asupersync::runtime::RuntimeBuilder;
use asupersync::security::SecurityContext;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

const MIB: usize = 1024 * 1024;
/// How many symbols the receiver lets wait in this test. The product's limit is 96 MiB, which a
/// file of this size would not reach.
const WAITING: usize = 4 * MIB;
/// What a receiver may take beside them: its buffers, the blocks it decodes and the allocator.
const ALLOWANCE: usize = 12 * MIB;
const TEST_TIMEOUT: Duration = Duration::from_secs(90);
/// After this time a process of a transfer ends itself.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(180);

/// Tells a process of this test that it is the receiver: the bytes of the file, for how many
/// milliseconds the disk stands still, and how many bytes of symbols may wait.
const RECEIVER: &str = "ATP_QUIC_MEMORY_RECEIVER";
/// Tells a process of this test that it is the sender: the receiver's address.
const SENDER: &str = "ATP_QUIC_MEMORY_SENDER";
const SOURCE: &str = "ATP_QUIC_MEMORY_SOURCE";

const LEAF_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBwTCCAWigAwIBAgIUTQyiZ96ufyKHVqRYRZBXpRQABGMwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAUMRIwEAYDVQQDDAlhdHBxLXRlc3QwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBbxlDvlrJDWhuXLXcrwcK4\n\
eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hdo4GSMIGPMBoGA1UdEQQTMBGCCWxv\n\
Y2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA\n\
MA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUTWWIxYJyvXlJNVcDd8An36rhuMQw\n\
HwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNzvtYwCgYIKoZIzj0EAwIDRwAw\n\
RAIgOkNWPyvljX7zxCWN9sJ/rpX7XV5ubXvNrPdV70sF8oECIGtMuJr6XEmcump1\n\
YuX2YYZ2gAU6aNU/up/PediXcN5u\n\
-----END CERTIFICATE-----\n";

const LEAF_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpE59cRbMDhBIZaha\n\
UPAvB8O86PWbkhxy/8cx/FrSa1ShRANCAASqge/wCghqQ7mK2i0YFNQQqYuxtyBb\n\
xlDvlrJDWhuXLXcrwcK4eQkpN3QBVt6JLUpAuYpUrQYUSL28G0cYl4hd\n\
-----END PRIVATE KEY-----\n";

const CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBlDCCATugAwIBAgIUYOTxo/FMMZjqCnJT+IDmJ2BNux0wCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMYXRwcS10ZXN0LWNhMCAXDTI2MDYxNjA1MTYyM1oYDzIxMjYw\n\
NTIzMDUxNjIzWjAXMRUwEwYDVQQDDAxhdHBxLXRlc3QtY2EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAASAsNg5paEJFgZwYGu7aCzsZYPyDyjzzcT7fi3O5JHGW0xA\n\
pTqjgqykWTDkyfwdITXWXIfrx2D2+QwoGXOV4OFSo2MwYTAdBgNVHQ4EFgQUG872\n\
eUJJNl9C6SZHmR9sCRNzvtYwHwYDVR0jBBgwFoAUG872eUJJNl9C6SZHmR9sCRNz\n\
vtYwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID\n\
RwAwRAIgFLcs0Qdsy190QfKzpvLj28srfpw6wZ2PURF20N+twm8CIFZMWnG65VsE\n\
WkX8ykcdUfalGtZ1XFOTo+aaWs+3gyI1\n\
-----END CERTIFICATE-----\n";

fn parse_one_cert(pem: &str) -> CertificateDer<'static> {
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    CertificateDer::pem_reader_iter(&mut reader)
        .next()
        .expect("one cert")
        .expect("valid cert pem")
}

fn leaf_key() -> PrivateKeyDer<'static> {
    let mut reader = std::io::BufReader::new(LEAF_KEY_PEM.as_bytes());
    PrivateKeyDer::pem_reader_iter(&mut reader)
        .next()
        .transpose()
        .expect("read key pem")
        .expect("one key")
}

fn client_tls() -> QuicClientTls {
    let alpn = vec![ATP_QUIC_ALPN.to_vec()];
    QuicClientTls {
        server_name: ServerName::try_from("localhost").expect("server name"),
        config: client_config(vec![parse_one_cert(CA_CERT_PEM)], alpn).expect("client config"),
    }
}

fn server_tls() -> QuicServerTls {
    let alpn = vec![ATP_QUIC_ALPN.to_vec()];
    QuicServerTls {
        config: server_config(vec![parse_one_cert(LEAF_CERT_PEM)], leaf_key(), alpn)
            .expect("server config"),
    }
}

/// The anonymous memory of this process now, where the system tells it (Linux). Unlike `VmHWM` it
/// leaves out the pages of the program file, which a first transfer has to load.
fn anonymous_bytes() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))?;
    let kib: usize = line.split_whitespace().next()?.parse().ok()?;
    Some(kib * 1024)
}

/// Runs `work` and prints by how much the anonymous memory grew at most, looked at every 2 ms. If
/// `work` takes too long, this process ends.
fn print_growth<T>(side: &str, work: impl FnOnce() -> T) -> T {
    let before = anonymous_bytes();
    let (stop, stopped) = mpsc::channel::<()>();
    let watcher = thread::spawn(move || {
        let started = Instant::now();
        let mut peak = before;
        while stopped.recv_timeout(Duration::from_millis(2)) == Err(mpsc::RecvTimeoutError::Timeout)
        {
            peak = peak.max(anonymous_bytes());
            if started.elapsed() > PROCESS_TIMEOUT {
                eprintln!("the transfer did not end within {PROCESS_TIMEOUT:?}");
                std::process::exit(3);
            }
        }
        peak
    });
    let result = work();
    drop(stop);
    let peak = watcher.join().expect("the watcher");
    if let (Some(before), Some(peak)) = (before, peak) {
        println!("the {side} grew by {} bytes", peak - before);
    }
    result
}

fn write_payload_streaming(path: &Path, len: usize) {
    let mut file = std::fs::File::create(path).expect("create source payload");
    let mut buf = vec![0u8; 1024 * 1024];
    let mut written = 0usize;
    while written < len {
        let take = buf.len().min(len - written);
        for (j, byte) in buf.iter_mut().enumerate().take(take) {
            *byte = ((written + j) % 251) as u8;
        }
        file.write_all(&buf[..take]).expect("write source chunk");
        written += take;
    }
    file.flush().expect("flush source payload");
}

fn files_are_identical(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    if ma.len() != mb.len() {
        return false;
    }
    let mut fa = std::io::BufReader::new(std::fs::File::open(a).expect("open a"));
    let mut fb = std::io::BufReader::new(std::fs::File::open(b).expect("open b"));
    let mut ba = vec![0u8; 256 * 1024];
    let mut bb = vec![0u8; 256 * 1024];
    loop {
        let na = fa.read(&mut ba).expect("read a");
        let nb = fb.read(&mut bb).expect("read b");
        if na != nb {
            return false;
        }
        if na == 0 {
            return true;
        }
        if ba[..na] != bb[..nb] {
            return false;
        }
    }
}

/// What both sides share. Symbol authentication makes the sender choose symbols.
fn config(bytes: usize) -> QuicConfig {
    let mut config = QuicConfig::default().with_symbol_auth(SecurityContext::for_testing(0xB05));
    config.chunk_size = 64 * 1024;
    config.symbol_size = 15 * 1024;
    config.max_block_size = 120 * 1024;
    config.max_datagram_size = 16 * 1024;
    config.max_transfer_bytes = bytes as u64;
    config.repair_overhead = 1.0;
    config.idle_timeout = TEST_TIMEOUT;
    config.handshake_timeout = TEST_TIMEOUT;
    config.accept_timeout = TEST_TIMEOUT;
    config
}

/// This test in a process of its own.
fn this_test() -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command.args([
        "--exact",
        "--nocapture",
        "a_receiver_holds_neither_the_file_nor_what_arrives_while_its_disk_stands_still",
    ]);
    command
}

fn send(address: &str) {
    let source = std::env::var_os(SOURCE).expect("a source");
    let bytes = std::fs::metadata(&source).expect("the source").len();
    let mut config = config(usize::try_from(bytes).expect("a size"));
    config.client_tls = Some(client_tls());
    let runtime = RuntimeBuilder::current_thread().build().expect("a runtime");
    let report = print_growth("sender", || {
        runtime.block_on(async {
            let cx = Cx::current().expect("a context");
            let receiver = address.parse().expect("an address");
            send_path(&cx, receiver, Path::new(&source), config, "atp-quic-client").await
        })
    })
    .expect("the sender");
    assert_eq!(report.bytes_sent, bytes);
    assert!(report.symbols_sent > 0, "the file went as a stream");
    assert!(report.receipt.committed && report.receipt.sha_ok && report.receipt.merkle_ok);
}

/// Receives one file from a sender that it starts itself.
fn receive(case: &str) {
    let numbers: Vec<usize> = case
        .split(' ')
        .map(|number| number.parse().expect("a number"))
        .collect();
    let [bytes, stall_ms, waiting] = numbers[..] else {
        panic!("{RECEIVER}={case}");
    };
    let stall = Duration::from_millis(stall_ms as u64);
    let folder = tempfile::Builder::new()
        .prefix("atp_quic_mem_")
        .tempdir()
        .expect("create the folder of the test");
    // A receiver refuses a destination behind a symbolic link.
    let root = folder.path().canonicalize().expect("resolve the folder");
    let (source, inbox) = (root.join("big.bin"), root.join("inbox"));
    std::fs::create_dir(&inbox).expect("create the inbox");
    write_payload_streaming(&source, bytes);
    let mut config = config(bytes);
    config.server_tls = Some(server_tls());

    // Both belong to this thread, which `block_on` drives the receive on.
    set_receiver_staging_stalls_for_testing(Duration::ZERO, stall, Duration::ZERO);
    set_receiver_waiting_symbol_limit_for_testing(waiting);
    let started = Instant::now();
    let (report, mut sender) = print_growth("receiver", || {
        let runtime = RuntimeBuilder::current_thread().build().expect("a runtime");
        runtime.block_on(async {
            let cx = Cx::current().expect("a context");
            let listen = "127.0.0.1:0".parse().unwrap();
            let endpoint = bind_server_endpoint(&cx, listen).await.expect("bind");
            let sender = this_test()
                .env_remove(RECEIVER)
                .env(SENDER, endpoint.local_addr().to_string())
                .env(SOURCE, &source)
                .spawn()
                .expect("start the sender");
            let report =
                receive_on_endpoint(&cx, endpoint, &inbox, &config, "atp-quic-server").await;
            (report, sender)
        })
    });
    let ended = sender.wait().expect("the sender ends");
    let report = report.expect("the receiver");
    assert!(ended.success(), "the sender: {ended}");
    assert!(
        started.elapsed() >= stall,
        "the disk never stood still for {stall:?}"
    );
    assert!(report.committed);
    assert_eq!(report.bytes_received, bytes as u64);
    assert!(
        files_are_identical(&source, &inbox.join("big.bin")),
        "the committed file must match the source"
    );
}

/// By how much a receiver of its own grew, where the system tells it.
fn growth_of_a_receiver(bytes: usize, stall_ms: usize, waiting: usize) -> Option<usize> {
    let done = this_test()
        .env(RECEIVER, format!("{bytes} {stall_ms} {waiting}"))
        .output()
        .expect("start the receiver");
    let text = String::from_utf8_lossy(&done.stdout);
    assert!(
        done.status.success(),
        "{bytes} bytes, {stall_ms} ms, {waiting} bytes may wait: {}\n{text}\n{}",
        done.status,
        String::from_utf8_lossy(&done.stderr)
    );
    let (_, rest) = text.split_once("the receiver grew by ")?;
    let growth = rest.split_whitespace().next()?.parse().ok()?;
    println!("{bytes} bytes, {stall_ms} ms, {waiting} bytes may wait: grew by {growth} bytes");
    Some(growth)
}

#[test]
fn a_receiver_holds_neither_the_file_nor_what_arrives_while_its_disk_stands_still() {
    if let Ok(address) = std::env::var(SENDER) {
        return send(&address);
    }
    if let Ok(case) = std::env::var(RECEIVER) {
        return receive(&case);
    }

    // Every transfer has processes of its own, so both can run at the same time.
    let growth = thread::scope(|scope| {
        [(24 * MIB, 5_000), (96 * MIB, 15_000)]
            .map(|(bytes, stall_ms)| {
                scope.spawn(move || growth_of_a_receiver(bytes, stall_ms, WAITING))
            })
            .map(|receiver| receiver.join().expect("a transfer"))
    });
    let [Some(small), Some(large)] = growth else {
        println!("this system does not tell the memory of a process; only the files were compared");
        return;
    };
    let most = WAITING + ALLOWANCE;
    assert!(small <= most, "24 MiB, 5 s: grew by {small} bytes");
    assert!(large <= most, "96 MiB, 15 s: grew by {large} bytes");
}
