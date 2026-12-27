//! Behavioral census for the "no ambient authority" claim
//! (br-asupersync-issue65-criticisms-kpmoy5.5.1, .5.3): every public I/O
//! entry point listed refuses with `[ASUP-E009]` when the calling task's `Cx`
//! lacks the IO capability, and the same calls succeed for a task whose `Cx`
//! carries it.
//!
//! The restricted census task is spawned from an ambient `Cx` narrowed with
//! `Cx::push_restriction` to every capability except IO, so its own runtime
//! mask lacks IO. Before calling anything it proves that state:
//! `Cx::current().io()` is `None`. Every call targets a fixture that exists
//! before the task starts (a loopback listener, files, a Unix socket, `true`),
//! so each call would succeed if allowed; the unrestricted run proves that. A
//! refusal counts only when it carries `[ASUP-E009]`; any other error is
//! recorded as `Failed`. `--nocapture` prints both tables with each error.
//!
//! The TLS handshakes need the `tls` feature and `IoUringFile` needs
//! `io-uring` on Linux; without the feature their rows are absent. The DNS
//! `Resolver` is covered hermetically: it queries a name server on loopback
//! that answers one made-up name.
//!
//! Not listed: `io::stdin` and its siblings, because the allowed run would use
//! the terminal of the test, and functions that take an open descriptor or
//! stream (`from_std`, `from_raw_fd`, `pair`), because they reach nothing that
//! their caller does not hold already. A TLS handshake over a stream that the
//! caller holds is listed all the same: it sends and receives by itself.

// The census is one future that awaits every entry point. Whether it is `Send`
// is a question deeper than the default limit of 128 levels; the crate itself
// sets the same limit.
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::cx::IoCapabilityDenied;
use asupersync::cx::cap::{CapSet, CapSetRuntimeMask};
use asupersync::net::dns::{Resolver, ResolverConfig};
use asupersync::runtime::{Runtime, RuntimeBuilder};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Every capability except IO: spawn, time, random, remote.
type NoIo = CapSet<true, true, true, false, true>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allowed,
    /// Refused with `[ASUP-E009]`.
    Refused,
    /// Failed for any other reason.
    Failed,
}

fn verdict<T, E: std::fmt::Display>(result: Result<T, E>) -> (Verdict, String) {
    match result {
        Ok(_) => (Verdict::Allowed, String::new()),
        Err(error) => {
            let detail = error.to_string();
            if detail.contains("[ASUP-E009]") {
                (Verdict::Refused, detail)
            } else {
                (Verdict::Failed, detail)
            }
        }
    }
}

/// The entry points, in census order.
const ENTRY_POINTS: &[&str] = &[
    "net::lookup_all",
    "net::lookup_one",
    "net::dns::Resolver::lookup_ip",
    "net::TcpStream::connect",
    "net::TcpStream::connect_timeout",
    "net::TcpSocket::connect",
    "net::happy_eyeballs_connect",
    "net::TcpListener::bind",
    "net::TcpSocket::listen",
    "net::UdpSocket::bind",
    #[cfg(unix)]
    "net::UnixListener::bind",
    #[cfg(unix)]
    "net::UnixStream::connect",
    #[cfg(unix)]
    "net::unix::UnixDatagram::bind",
    #[cfg(unix)]
    "net::unix::UnixDatagram::connect",
    #[cfg(unix)]
    "net::unix::UnixDatagram::send_to",
    #[cfg(target_os = "linux")]
    "net::UnixListener::bind_abstract",
    #[cfg(target_os = "linux")]
    "net::UnixStream::connect_abstract",
    #[cfg(target_os = "linux")]
    "net::unix::UnixDatagram::bind_abstract",
    #[cfg(target_os = "linux")]
    "net::unix::UnixDatagram::connect_abstract",
    #[cfg(feature = "tls")]
    "tls::TlsConnector::connect",
    #[cfg(feature = "tls")]
    "tls::TlsAcceptor::accept",
    #[cfg(feature = "tls")]
    "tls::TlsAcceptor::accept_with_early_data",
    "fs::File::create",
    "fs::File::open",
    "fs::File::create_new",
    "fs::OpenOptions::open",
    "fs::write",
    "fs::write_atomic",
    "fs::write_atomic_offloaded",
    "fs::stage_write_atomic",
    "fs::read",
    "fs::read_to_string",
    "fs::copy",
    "fs::metadata",
    "fs::symlink_metadata",
    "fs::try_exists",
    "fs::canonicalize",
    #[cfg(unix)]
    "fs::set_permissions",
    "fs::read_dir",
    "fs::rename",
    "fs::hard_link",
    #[cfg(unix)]
    "fs::symlink",
    #[cfg(unix)]
    "fs::read_link",
    "fs::remove_file",
    "fs::create_dir",
    "fs::create_dir_all",
    "fs::remove_dir",
    "fs::remove_dir_all",
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    "fs::IoUringFile::open",
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    "fs::IoUringFile::create",
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    "fs::IoUringFile::open_owned",
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    "fs::IoUringFile::create_owned",
    #[cfg(any(not(feature = "slim-runtime-profile"), feature = "process"))]
    "process::Command::spawn",
    #[cfg(all(
        feature = "full-platform",
        any(target_os = "linux", target_os = "macos")
    ))]
    "process::ExactImageCommand::spawn",
    #[cfg(unix)]
    "signal::signal",
    "http::Client::send_get",
];

/// A loopback HTTP/1.1 server on a std thread that answers one request with
/// an empty 200.
fn one_shot_http_server() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind http server");
    let addr = listener.local_addr().expect("http server addr");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut request = Vec::new();
            let mut buf = [0_u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    addr
}

/// The made-up name the loopback name server answers.
const CENSUS_HOST: &str = "census.asupersync.test";

/// A UDP name server on loopback, on a std thread, that answers an A query
/// for `CENSUS_HOST` with 127.0.0.1 and any other query with no records.
fn loopback_name_server() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind name server");
    let addr = socket.local_addr().expect("name server addr");
    std::thread::spawn(move || {
        let mut buf = [0_u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let query = &buf[..n];
            // The question follows the 12-byte header: labels, a zero byte,
            // QTYPE and QCLASS.
            let mut end = 12;
            let mut labels = Vec::new();
            while end < n && query[end] != 0 {
                let len = usize::from(query[end]);
                let label = query.get(end + 1..end + 1 + len).unwrap_or_default();
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                end += 1 + len;
            }
            if end + 5 > n {
                continue;
            }
            let qtype = u16::from_be_bytes([query[end + 1], query[end + 2]]);
            let found = qtype == 1 && labels.join(".") == CENSUS_HOST;
            // Header and question echoed; RA, NOERROR; one answer or none.
            let mut response = query[..end + 5].to_vec();
            response[2] = 0x80 | (query[2] & 0x01);
            response[3] = 0x80;
            response[6..12].copy_from_slice(&[0, u8::from(found), 0, 0, 0, 0]);
            if found {
                // A pointer to the question's name, type A, class IN, TTL 60.
                response.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                response.extend_from_slice(&[127, 0, 0, 1]);
            }
            let _ = socket.send_to(&response, peer);
        }
    });
    addr
}

/// What each call targets; all of it exists before the census task starts.
struct Fixtures {
    dir: PathBuf,
    tcp_target: SocketAddr,
    http: SocketAddr,
    name_server: SocketAddr,
    #[cfg(unix)]
    unix_peer: PathBuf,
    #[cfg(unix)]
    datagram_peer: PathBuf,
    #[cfg(target_os = "linux")]
    abstract_peer: Vec<u8>,
    #[cfg(target_os = "linux")]
    abstract_datagram_peer: Vec<u8>,
    #[cfg(feature = "tls")]
    tls: (asupersync::tls::TlsConnector, asupersync::tls::TlsAcceptor),
}

/// A client and a server that trust the certificate of the test fixtures.
#[cfg(feature = "tls")]
fn tls_peers() -> (asupersync::tls::TlsConnector, asupersync::tls::TlsAcceptor) {
    use asupersync::tls::{
        Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder, TlsConnectorBuilder,
    };
    const CERT: &[u8] = include_bytes!("fixtures/tls/server.crt");
    const KEY: &[u8] = include_bytes!("fixtures/tls/server.key");
    let connector = TlsConnectorBuilder::new()
        .add_root_certificates(Certificate::from_pem(CERT).expect("fixture certificate"))
        .build()
        .expect("TLS client");
    let acceptor = TlsAcceptorBuilder::new(
        CertificateChain::from_pem(CERT).expect("fixture chain"),
        PrivateKey::from_pem(KEY).expect("fixture key"),
    )
    .build()
    .expect("TLS server");
    (connector, acceptor)
}

async fn census(cx: Cx, fx: Fixtures) -> Vec<(&'static str, Verdict, String)> {
    let dir = fx.dir;
    let mut rows = Vec::new();
    let mut record = |name: &'static str, (verdict, detail): (Verdict, String)| {
        rows.push((name, verdict, detail));
    };

    record(
        "net::lookup_all",
        verdict(asupersync::net::lookup_all("localhost:80").await),
    );
    record(
        "net::lookup_one",
        verdict(asupersync::net::lookup_one("localhost:80").await),
    );
    let resolver = Resolver::with_config(ResolverConfig {
        nameservers: vec![fx.name_server],
        cache_enabled: false,
        retries: 0,
        timeout: Duration::from_secs(5),
        ..ResolverConfig::default()
    });
    record(
        "net::dns::Resolver::lookup_ip",
        verdict(resolver.lookup_ip(CENSUS_HOST).await),
    );
    record(
        "net::TcpStream::connect",
        verdict(asupersync::net::TcpStream::connect(fx.tcp_target).await),
    );
    record(
        "net::TcpStream::connect_timeout",
        verdict(
            asupersync::net::TcpStream::connect_timeout(fx.tcp_target, Duration::from_secs(5))
                .await,
        ),
    );
    let socket = asupersync::net::TcpSocket::new_v4().expect("socket options");
    record(
        "net::TcpSocket::connect",
        verdict(socket.connect(fx.tcp_target).await),
    );
    record(
        "net::happy_eyeballs_connect",
        verdict(
            asupersync::net::happy_eyeballs_connect(
                &[fx.tcp_target],
                &asupersync::net::HappyEyeballsConfig::default(),
            )
            .await,
        ),
    );
    record(
        "net::TcpListener::bind",
        verdict(asupersync::net::TcpListener::bind("127.0.0.1:0").await),
    );
    let socket = asupersync::net::TcpSocket::new_v4().expect("socket options");
    socket
        .bind("127.0.0.1:0".parse().expect("loopback"))
        .expect("bind only records the address");
    record("net::TcpSocket::listen", verdict(socket.listen(1)));
    record(
        "net::UdpSocket::bind",
        verdict(asupersync::net::UdpSocket::bind("127.0.0.1:0").await),
    );
    #[cfg(unix)]
    {
        record(
            "net::UnixListener::bind",
            verdict(asupersync::net::UnixListener::bind(dir.join("census.sock")).await),
        );
        record(
            "net::UnixStream::connect",
            verdict(asupersync::net::UnixStream::connect(&fx.unix_peer).await),
        );
        use asupersync::net::unix::UnixDatagram;
        record(
            "net::unix::UnixDatagram::bind",
            verdict(UnixDatagram::bind(dir.join("datagram.sock"))),
        );
        let datagram = UnixDatagram::unbound().expect("an unbound socket reaches nobody");
        record(
            "net::unix::UnixDatagram::connect",
            verdict(datagram.connect(&fx.datagram_peer)),
        );
        let mut datagram = UnixDatagram::unbound().expect("an unbound socket reaches nobody");
        record(
            "net::unix::UnixDatagram::send_to",
            verdict(datagram.send_to(b"census", &fx.datagram_peer).await),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use asupersync::net::unix::UnixDatagram;
        let own_name = |kind: &str| format!("{}-own-{kind}", dir.display()).into_bytes();
        record(
            "net::UnixListener::bind_abstract",
            verdict(asupersync::net::UnixListener::bind_abstract(&own_name("stream")).await),
        );
        record(
            "net::UnixStream::connect_abstract",
            verdict(asupersync::net::UnixStream::connect_abstract(&fx.abstract_peer).await),
        );
        record(
            "net::unix::UnixDatagram::bind_abstract",
            verdict(UnixDatagram::bind_abstract(&own_name("datagram"))),
        );
        let datagram = UnixDatagram::unbound().expect("an unbound socket reaches nobody");
        record(
            "net::unix::UnixDatagram::connect_abstract",
            verdict(datagram.connect_abstract(&fx.abstract_datagram_peer)),
        );
    }
    #[cfg(feature = "tls")]
    {
        let (connector, acceptor) = &fx.tls;
        let (client_io, server_io) = asupersync::io::duplex(16 * 1024);
        let (connected, accepted) = futures_lite::future::zip(
            connector.connect("localhost", client_io),
            acceptor.accept(server_io),
        )
        .await;
        record("tls::TlsConnector::connect", verdict(connected));
        record("tls::TlsAcceptor::accept", verdict(accepted));
        let (client_io, server_io) = asupersync::io::duplex(16 * 1024);
        let (_, accepted) = futures_lite::future::zip(
            connector.connect("localhost", client_io),
            acceptor.accept_with_early_data(server_io),
        )
        .await;
        record(
            "tls::TlsAcceptor::accept_with_early_data",
            verdict(accepted),
        );
    }

    record(
        "fs::File::create",
        verdict(asupersync::fs::File::create(dir.join("created")).await),
    );
    record(
        "fs::File::open",
        verdict(asupersync::fs::File::open(dir.join("existing")).await),
    );
    record(
        "fs::File::create_new",
        verdict(asupersync::fs::File::create_new(dir.join("created_new")).await),
    );
    record(
        "fs::OpenOptions::open",
        verdict(
            asupersync::fs::OpenOptions::new()
                .read(true)
                .open(dir.join("existing"))
                .await,
        ),
    );
    record(
        "fs::write",
        verdict(asupersync::fs::write(dir.join("written"), b"census").await),
    );
    record(
        "fs::write_atomic",
        verdict(asupersync::fs::write_atomic(dir.join("replaced"), b"census").await),
    );
    record(
        "fs::write_atomic_offloaded",
        verdict(asupersync::fs::write_atomic_offloaded(dir.join("replaced"), b"census").await),
    );
    record(
        "fs::stage_write_atomic",
        verdict(asupersync::fs::stage_write_atomic(dir.join("staged"), b"census").await),
    );
    record(
        "fs::read",
        verdict(asupersync::fs::read(dir.join("existing")).await),
    );
    record(
        "fs::read_to_string",
        verdict(asupersync::fs::read_to_string(dir.join("existing")).await),
    );
    record(
        "fs::copy",
        verdict(asupersync::fs::copy(dir.join("existing"), dir.join("copied")).await),
    );
    record(
        "fs::metadata",
        verdict(asupersync::fs::metadata(dir.join("existing")).await),
    );
    record(
        "fs::symlink_metadata",
        verdict(asupersync::fs::symlink_metadata(dir.join("existing")).await),
    );
    record(
        "fs::try_exists",
        verdict(asupersync::fs::try_exists(dir.join("existing")).await),
    );
    record(
        "fs::canonicalize",
        verdict(asupersync::fs::canonicalize(dir.join("existing")).await),
    );
    #[cfg(unix)]
    record(
        "fs::set_permissions",
        verdict(
            asupersync::fs::set_permissions(
                dir.join("existing"),
                asupersync::fs::Permissions::from_mode(0o600),
            )
            .await,
        ),
    );
    record(
        "fs::read_dir",
        verdict(asupersync::fs::read_dir(&dir).await),
    );
    record(
        "fs::rename",
        verdict(asupersync::fs::rename(dir.join("to_rename"), dir.join("renamed")).await),
    );
    record(
        "fs::hard_link",
        verdict(asupersync::fs::hard_link(dir.join("existing"), dir.join("linked")).await),
    );
    #[cfg(unix)]
    {
        record(
            "fs::symlink",
            verdict(asupersync::fs::symlink(dir.join("existing"), dir.join("symlink")).await),
        );
        record(
            "fs::read_link",
            verdict(asupersync::fs::read_link(dir.join("existing_symlink")).await),
        );
    }
    record(
        "fs::remove_file",
        verdict(asupersync::fs::remove_file(dir.join("to_remove")).await),
    );
    record(
        "fs::create_dir",
        verdict(asupersync::fs::create_dir(dir.join("made")).await),
    );
    record(
        "fs::create_dir_all",
        verdict(asupersync::fs::create_dir_all(dir.join("made_all/below")).await),
    );
    record(
        "fs::remove_dir",
        verdict(asupersync::fs::remove_dir(dir.join("empty_dir")).await),
    );
    record(
        "fs::remove_dir_all",
        verdict(asupersync::fs::remove_dir_all(dir.join("full_dir")).await),
    );
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        use asupersync::fs::IoUringFile;
        record(
            "fs::IoUringFile::open",
            verdict(IoUringFile::open(dir.join("existing"))),
        );
        record(
            "fs::IoUringFile::create",
            verdict(IoUringFile::create(dir.join("ring_created"))),
        );
        record(
            "fs::IoUringFile::open_owned",
            verdict(IoUringFile::open_owned(dir.join("existing")).await),
        );
        record(
            "fs::IoUringFile::create_owned",
            verdict(IoUringFile::create_owned(dir.join("ring_created_owned")).await),
        );
    }

    #[cfg(any(not(feature = "slim-runtime-profile"), feature = "process"))]
    {
        let spawned = asupersync::process::Command::new("true").spawn();
        let spawned = spawned.map(|mut child| {
            // `true` exits at once; reap it.
            let _ = child.wait();
        });
        record("process::Command::spawn", verdict(spawned));
    }
    #[cfg(all(
        feature = "full-platform",
        any(target_os = "linux", target_os = "macos")
    ))]
    {
        let spawned = asupersync::process::ExactImageCommand::new("/usr/bin/true").spawn();
        let spawned = spawned.map(|mut child| {
            let _ = child.wait();
        });
        record("process::ExactImageCommand::spawn", verdict(spawned));
    }

    #[cfg(unix)]
    record(
        "signal::signal",
        verdict(asupersync::signal::signal(
            asupersync::signal::SignalKind::user_defined1(),
        )),
    );

    let url = format!("http://{}/census", fx.http);
    record(
        "http::Client::send_get",
        verdict(
            asupersync::http::client::Client::new()
                .send_get(&cx, &url)
                .await,
        ),
    );
    rows
}

/// Runs the census in a task whose `Cx` lacks IO (`restricted`) or carries
/// it, and asserts that every entry point is refused or allowed accordingly.
fn run_census(runtime: Runtime, label: &str, restricted: bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    for file in ["existing", "to_rename", "to_remove"] {
        std::fs::write(dir.path().join(file), b"fixture").expect("create fixture");
    }
    for folder in ["empty_dir", "full_dir/below"] {
        std::fs::create_dir_all(dir.path().join(folder)).expect("create fixture");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("existing", dir.path().join("existing_symlink"))
        .expect("create fixture");
    #[cfg(unix)]
    let unix_peer = dir.path().join("peer.sock");
    #[cfg(unix)]
    let _unix_listener = std::os::unix::net::UnixListener::bind(&unix_peer).expect("bind peer");
    #[cfg(unix)]
    let datagram_peer = dir.path().join("datagram_peer.sock");
    #[cfg(unix)]
    let _datagram_peer =
        std::os::unix::net::UnixDatagram::bind(&datagram_peer).expect("bind datagram peer");
    #[cfg(target_os = "linux")]
    let (abstract_peer, abstract_datagram_peer, _abstract_sockets) = {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
        // The folder's name makes these unique on the machine.
        let stream = format!("{}-stream", dir.path().display()).into_bytes();
        let datagram = format!("{}-datagram", dir.path().display()).into_bytes();
        let sockets = (
            UnixListener::bind_addr(&SocketAddr::from_abstract_name(&stream).expect("name"))
                .expect("bind abstract peer"),
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&datagram).expect("name"))
                .expect("bind abstract datagram peer"),
        );
        (stream, datagram, sockets)
    };
    let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind connect target");
    let fx = Fixtures {
        dir: dir.path().to_path_buf(),
        tcp_target: target.local_addr().expect("connect target addr"),
        http: one_shot_http_server(),
        name_server: loopback_name_server(),
        #[cfg(unix)]
        unix_peer,
        #[cfg(unix)]
        datagram_peer,
        #[cfg(target_os = "linux")]
        abstract_peer,
        #[cfg(target_os = "linux")]
        abstract_datagram_peer,
        #[cfg(feature = "tls")]
        tls: tls_peers(),
    };

    let rows = runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let mut handle = if restricted {
            // The guard must not live across an await.
            let _no_io = Cx::push_restriction(<NoIo as CapSetRuntimeMask>::MASK);
            let narrowed = Cx::current().expect("narrowed ambient cx");
            assert!(narrowed.io().is_none(), "the narrowed ambient cx lacks IO");
            narrowed
                .spawn(move |task_cx| async move {
                    // State witness: the census task itself runs without IO.
                    let ambient = Cx::current().expect("task cx");
                    assert!(
                        ambient.io().is_none(),
                        "the census task must run with IO masked out"
                    );
                    census(task_cx, fx).await
                })
                .expect("spawn the census task")
        } else {
            cx.spawn(move |task_cx| census(task_cx, fx))
                .expect("spawn the census task")
        };
        handle.join(&cx).await.expect("the census task completes")
    });
    // A refusal must come before the effect: nobody knocked on this port.
    assert_eq!(somebody_connected(&target), !restricted, "{label}");

    println!(
        "capability IO census ({label}), task Cx {}:",
        if restricted { "without IO" } else { "with IO" }
    );
    for (name, verdict, detail) in &rows {
        println!("  {name:<34} {verdict:?} {detail}");
    }
    let expected = if restricted {
        Verdict::Refused
    } else {
        Verdict::Allowed
    };
    let observed: Vec<(&str, Verdict)> = rows.iter().map(|(n, v, _)| (*n, *v)).collect();
    let wanted: Vec<(&str, Verdict)> = ENTRY_POINTS.iter().map(|n| (*n, expected)).collect();
    assert_eq!(
        observed, wanted,
        "an I/O entry point changed how it treats the task's IO capability; see the \
         owner decision (kpmoy5.5.2) and the gate (kpmoy5.5.3)"
    );
}

/// Whether a connection to `listener` is waiting. On loopback it is as soon as
/// the client's `connect` has returned.
fn somebody_connected(listener: &std::net::TcpListener) -> bool {
    listener.set_nonblocking(true).expect("nonblocking");
    match listener.accept() {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(error) => panic!("accept: {error}"),
    }
}

/// The gate asks the task's context and not the runtime, so a task of the
/// deterministic runtime is refused as well, and it can open what an equal
/// task with IO can. Connecting is tried only without IO: the virtual reactor
/// of this runtime never reports a real socket as ready.
#[test]
fn a_lab_task_without_io_is_refused_a_socket_and_a_file() {
    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::types::Budget;
    use std::sync::{Arc, Mutex};

    for restricted in [true, false] {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("existing");
        std::fs::write(&file, b"fixture").expect("create fixture");
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind connect target");
        let address = target.local_addr().expect("connect target addr");
        let rows = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&rows);

        let mut lab = LabRuntime::new(LabConfig::new(0x2501).max_steps(10_000));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let (task, _handle) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("lab task cx");
                let mut child = {
                    let _no_io =
                        restricted.then(|| Cx::push_restriction(<NoIo as CapSetRuntimeMask>::MASK));
                    Cx::current()
                        .expect("ambient cx")
                        .spawn(move |task_cx| async move {
                            assert_eq!(task_cx.capabilities().io, !restricted);
                            let mut rows = vec![
                                verdict(asupersync::net::TcpListener::bind("127.0.0.1:0").await),
                                verdict(asupersync::net::UdpSocket::bind("127.0.0.1:0").await),
                                verdict(asupersync::fs::read(&file).await),
                                verdict(asupersync::fs::File::open(&file).await),
                                verdict(
                                    task_cx
                                        .with_ambient(asupersync::fs::File::open(&file))
                                        .await,
                                ),
                            ];
                            if restricted {
                                rows.push(verdict(
                                    asupersync::net::TcpStream::connect(address).await,
                                ));
                            }
                            rows
                        })
                        .expect("spawn the census task")
                };
                let observed = child.join(&cx).await.expect("the census task completes");
                *sink.lock().expect("rows") = observed;
            })
            .expect("create the lab task");
        lab.scheduler.lock().schedule(task, 0);
        lab.run_until_quiescent();

        let rows = std::mem::take(&mut *rows.lock().expect("rows"));
        println!("lab census, restricted={restricted}: {rows:?}");
        let expected = if restricted {
            vec![Verdict::Refused; 6]
        } else {
            vec![Verdict::Allowed; 5]
        };
        let observed: Vec<Verdict> = rows.iter().map(|(verdict, _)| *verdict).collect();
        assert_eq!(observed, expected, "restricted={restricted}: {rows:?}");
        assert!(!somebody_connected(&target));
    }
}

#[test]
fn io_entry_points_refuse_without_io_current_thread() {
    run_census(
        RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime"),
        "current_thread",
        true,
    );
}

#[test]
fn io_entry_points_refuse_without_io_multi_thread() {
    run_census(
        RuntimeBuilder::multi_thread()
            .build()
            .expect("build runtime"),
        "multi_thread",
        true,
    );
}

#[test]
fn io_entry_points_proceed_with_io_current_thread() {
    run_census(
        RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime"),
        "current_thread",
        false,
    );
}

#[test]
fn io_entry_points_proceed_with_io_multi_thread() {
    run_census(
        RuntimeBuilder::multi_thread()
            .build()
            .expect("build runtime"),
        "multi_thread",
        false,
    );
}

/// A thread outside the runtime has no current `Cx`, so the gate does not
/// apply to it.
#[test]
fn a_thread_outside_the_runtime_is_not_gated() {
    std::thread::spawn(|| {
        assert!(Cx::current().is_none(), "no ambient cx on a plain thread");
        #[cfg(any(not(feature = "slim-runtime-profile"), feature = "process"))]
        {
            let mut child = asupersync::process::Command::new("true")
                .spawn()
                .expect("spawn outside the runtime");
            let _ = child.wait();
        }
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("temp dir");
            asupersync::net::unix::UnixDatagram::bind(dir.path().join("plain.sock"))
                .expect("bind outside the runtime");
        }
    })
    .join()
    .expect("the plain thread finishes");
}

/// The refusal is typed: the `io::Error` carries [`IoCapabilityDenied`]
/// naming the entry point.
#[test]
fn the_refusal_carries_the_typed_denial() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let denied = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let mut handle = {
            let _no_io = Cx::push_restriction(<NoIo as CapSetRuntimeMask>::MASK);
            Cx::current()
                .expect("narrowed ambient cx")
                .spawn(|_| async {
                    let error = asupersync::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect_err("refused without IO");
                    let kind = error.kind();
                    let denied = error
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<IoCapabilityDenied>())
                        .copied();
                    (kind, denied)
                })
                .expect("spawn")
        };
        handle.join(&cx).await.expect("join")
    });
    assert_eq!(denied.0, std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        denied.1.map(|d| d.operation()),
        Some("net::TcpListener::bind")
    );
}

/// `signal::ctrl_c` keeps the typed denial of the `signal` call it makes,
/// instead of reporting that Ctrl+C is unsupported on this platform.
#[test]
fn ctrl_c_refuses_with_the_typed_denial() {
    use std::future::Future;
    use std::task::Poll;
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let denied = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let mut handle = {
            let _no_io = Cx::push_restriction(<NoIo as CapSetRuntimeMask>::MASK);
            Cx::current()
                .expect("narrowed ambient cx")
                .spawn(|_| async {
                    // One poll: a refusal is immediate, and a wait for a real
                    // Ctrl+C would mean the handler was installed without IO.
                    let mut wait = std::pin::pin!(asupersync::signal::ctrl_c());
                    let polled =
                        std::future::poll_fn(|task| Poll::Ready(wait.as_mut().poll(task))).await;
                    let Poll::Ready(result) = polled else {
                        panic!("ctrl_c waited for a signal in a task without IO");
                    };
                    let error = result.expect_err("refused without IO");
                    let kind = error.kind();
                    let denied = error
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<IoCapabilityDenied>())
                        .copied();
                    (kind, denied)
                })
                .expect("spawn")
        };
        handle.join(&cx).await.expect("join")
    });
    assert_eq!(denied.0, std::io::ErrorKind::PermissionDenied);
    assert_eq!(denied.1.map(|d| d.operation()), Some("signal::signal"));
}

/// `Cx::with_ambient` is the explicit form of the entry points: inside it
/// they are checked against the context passed, not the calling task's.
#[test]
fn with_ambient_checks_against_the_supplied_context() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let (granted, narrowed_by_type) = runtime.block_on(async {
        let cx = Cx::current().expect("root cx");
        let full = cx.clone();
        let mut handle = {
            let _no_io = Cx::push_restriction(<NoIo as CapSetRuntimeMask>::MASK);
            Cx::current()
                .expect("narrowed ambient cx")
                .spawn(move |task_cx| async move {
                    let own = asupersync::net::TcpListener::bind("127.0.0.1:0").await;
                    assert!(own.is_err(), "the task itself has no IO");
                    let own = task_cx
                        .with_ambient(asupersync::net::TcpListener::bind("127.0.0.1:0"))
                        .await;
                    assert!(own.is_err(), "its own context grants it none either");
                    // The full context it was handed carries IO.
                    full.with_ambient(asupersync::net::TcpListener::bind("127.0.0.1:0"))
                        .await
                        .map(|_| ())
                })
                .expect("spawn")
        };
        let granted = handle.join(&cx).await.expect("join");
        // A context narrowed by its capability type alone has no IO either.
        let narrowed_by_type = cx
            .clone()
            .restrict::<NoIo>()
            .with_ambient(asupersync::net::TcpListener::bind("127.0.0.1:0"))
            .await
            .map(|_| ());
        (granted, narrowed_by_type)
    });
    assert!(granted.is_ok(), "{granted:?}");
    let error = narrowed_by_type.expect_err("a type-narrowed context refuses");
    assert!(error.to_string().contains("[ASUP-E009]"), "{error}");
}
