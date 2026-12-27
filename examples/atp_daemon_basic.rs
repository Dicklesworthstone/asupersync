//! An ATP receiver that takes transfers until it is stopped, and a sender.
//!
//! Both sides use the native QUIC transport, the one behind `atp` and `atpd`.
//! The receiver compares every file with its digest before it moves the file
//! into its folder, and the sender waits for the receiver's receipt. Run with
//! `cargo run --example atp_daemon_basic --features tls`.
//!
//! Each side proves who it is with a certificate, and the receiver has a list
//! of the certificates that may send. Without such a list, anybody who reaches
//! the port could store files.

// The transport's nested futures exceed the compiler's default depth of 128.
#![recursion_limit = "256"]

use asupersync::channel::mpsc;
use asupersync::net::atp::protocol::PeerId;
use asupersync::net::atp::sdk::{
    AtpSdk, NativeClientAuthorization, NativeClientCertificateId, NativeReceiver,
    NativeTlsIdentity, NativeTransferClient, SessionConfig,
};
use asupersync::net::atp::transport_quic::{QuicConfig, QuicReceiveOptions};
use asupersync::{Cx, main};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::path::{Path, PathBuf};

/// One test certificate for both sides. Give every real node its own.
fn certificate() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(include_bytes!("../tests/fixtures/tls/server.crt"))
        .expect("read the certificate")
}

fn identity() -> NativeTlsIdentity {
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("../tests/fixtures/tls/server.key"))
        .expect("read the private key");
    NativeTlsIdentity::new(vec![certificate()], key).expect("a certificate and its key")
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate()).expect("trust the certificate");
    roots
}

fn node(name: &str) -> AtpSdk {
    AtpSdk::new_in_process(SessionConfig {
        local_peer: PeerId::from_label(name),
        ..SessionConfig::default()
    })
}

/// TLS authenticates every packet, so the symbols need no key of their own.
fn transport() -> QuicConfig {
    QuicConfig::default().use_transport_authenticated_symbols()
}

fn receiver() -> NativeTransferClient {
    let allowed = NativeClientCertificateId::from_certificate(&certificate());
    let senders = NativeClientAuthorization::new(roots(), [allowed]).expect("a list of senders");
    node("receiver")
        .authorized_native_receiver(transport(), identity(), senders)
        .expect("configure the receiver")
}

fn sender() -> NativeTransferClient {
    let receiver = ServerName::try_from("localhost").expect("the name in the certificate");
    node("sender")
        .native_sender_with_identity(transport(), receiver, roots(), identity())
        .expect("configure the sender")
}

/// Takes one transfer after another and tells `stored` which files arrived.
async fn serve(
    cx: &Cx,
    client: NativeTransferClient,
    mut listener: NativeReceiver,
    inbox: PathBuf,
    stored: mpsc::Sender<Vec<PathBuf>>,
) {
    let address = listener.local_addr();
    loop {
        // A listener takes one transfer. Open the next one before anybody hears
        // about this one, so that the next sender finds it.
        let received = listener.receive(cx).await;
        let options = QuicReceiveOptions::default();
        let Ok(next) = client.bind_receiver(cx, address, &inbox, options).await else {
            return;
        };
        listener = next;
        match received {
            Ok(report) => {
                if stored.send(cx, report.committed_paths).await.is_err() {
                    return;
                }
            }
            // Nobody came for a minute, or a transfer failed. Neither ends the receiver.
            Err(error) => eprintln!("receiver: {error}"),
        }
    }
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("a folder")).expect("make the folder");
    std::fs::write(path, bytes).expect("write a file to send");
}

#[main]
async fn main(cx: &Cx) {
    let temporary = tempfile::tempdir().expect("a folder for this run");
    let folder = temporary.path().canonicalize().expect("its full path");
    let (inbox, outbox) = (folder.join("inbox"), folder.join("outbox"));
    write(&outbox.join("letter.txt"), b"Dear reader,\n");
    write(&outbox.join("photos/cat.raw"), &vec![7; 300_000]);
    write(&outbox.join("photos/dog.raw"), &vec![9; 200_000]);

    let client = receiver();
    let anywhere = "127.0.0.1:0".parse().expect("an address");
    let listener = client
        .bind_receiver(cx, anywhere, &inbox, QuicReceiveOptions::default())
        .await
        .expect("open the port");
    let address = listener.local_addr();
    let (stored, mut arrivals) = mpsc::channel(1);
    let store = inbox.clone();
    let mut daemon = cx
        .spawn(move |cx| async move { serve(&cx, client, listener, store, stored).await })
        .expect("start the receiver");

    let sender = sender();
    for name in ["letter.txt", "photos"] {
        let report = sender
            .send_path(cx, address, &outbox.join(name))
            .await
            .expect("the receipt");
        println!("sent {name}: {} bytes", report.bytes_sent);
        let mut files = arrivals.recv(cx).await.expect("the receiver's report");
        files.sort();
        for file in files {
            let name = file.strip_prefix(&inbox).expect("a file in the inbox");
            assert_eq!(
                std::fs::read(&file).expect("read the copy"),
                std::fs::read(outbox.join(name)).expect("read the original")
            );
            println!("stored {}", name.display());
        }
    }

    // Cancelling the task ends the wait for the next sender and closes the port.
    daemon.abort();
    let _ = daemon.join(cx).await;
    std::net::UdpSocket::bind(address).expect("the port is free again");
    println!("the receiver has stopped");
}
