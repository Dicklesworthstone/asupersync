#![recursion_limit = "256"]
//! End-to-end gate for the real ATP-over-TCP transport (`asupersync-qk02uw`).
//!
//! Two independent runtimes (mirroring two processes) move a real file and a
//! real directory tree across a loopback TCP socket, and the bytes must arrive
//! byte-identical with matching SHA-256 + merkle root. A sender pointed at a
//! dead port must fail closed. This is the regression wall that prevents the
//! transport from ever silently reverting to the old facade.
#![allow(missing_docs)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use asupersync::cx::Cx;
use asupersync::net::TcpListener;
use asupersync::net::atp::transport_tcp::{
    ReceiveReport, SendReport, TransferConfig, TransportError, receive_once, send_path,
};
use asupersync::runtime::RuntimeBuilder;

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!(
        "atp_tcp_e2e_{label}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("create e2e temp root");
    // Canonicalize so no ancestor is an OS-level symlink (macOS
    // /var -> /private/var): the ATP destination traversal defense
    // correctly rejects symlinked ancestors, and these loopback
    // destinations must be judged only on their own tree.
    root.canonicalize().expect("canonicalize e2e temp root")
}

fn preserve_artifact_root(root: &Path) {
    // Keep loopback artifacts for failure forensics and avoid directory deletion
    // from agent-owned test runs.
    let _ = root;
}

/// Spawn a receiver on its own runtime/thread; returns the bound address and a
/// join handle yielding the receive result.
fn spawn_receiver(
    dest_dir: PathBuf,
) -> (
    SocketAddr,
    thread::JoinHandle<Result<ReceiveReport, TransportError>>,
) {
    spawn_receiver_with_config(dest_dir, TransferConfig::default())
}

fn spawn_receiver_with_config(
    dest_dir: PathBuf,
    config: TransferConfig,
) -> (
    SocketAddr,
    thread::JoinHandle<Result<ReceiveReport, TransportError>>,
) {
    let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
    let handle = thread::spawn(move || {
        let runtime = RuntimeBuilder::multi_thread()
            .build()
            .expect("receiver runtime");
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("receiver cx");
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            addr_tx.send(addr).expect("send addr");
            receive_once(&cx, &listener, &dest_dir, config, "receiver").await
        }))
    });
    let addr = addr_rx.recv().expect("receiver bound address");
    (addr, handle)
}

fn run_sender(addr: SocketAddr, source: PathBuf) -> Result<SendReport, TransportError> {
    run_sender_with_config(addr, source, TransferConfig::default())
}

fn run_sender_with_config(
    addr: SocketAddr,
    source: PathBuf,
    config: TransferConfig,
) -> Result<SendReport, TransportError> {
    let runtime = RuntimeBuilder::multi_thread()
        .build()
        .expect("sender runtime");
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("sender cx");
        send_path(&cx, addr, &source, config, "sender").await
    }))
}

#[test]
fn large_directory_roundtrip_segments_manifest_and_receipt() {
    use asupersync::atp::object::MetadataPolicy;
    use asupersync::net::atp::protocol::frames::MAX_FRAME_SIZE;
    use std::time::Duration;

    const FILES: u32 = 8192;
    let root = unique_tmp("segmented_tree");
    let source = root.join("project");
    let destination = root.join("inbox");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&destination).unwrap();
    let names: Vec<String> = (0..FILES)
        .map(|index| format!("{index:04x}-{}.bin", "f".repeat(119)))
        .collect();
    assert!(names.iter().all(|name| name.len() == 128));
    // The names alone exceed the unchanged wire-frame limit. This lower bound
    // proves the mandatory manifest cannot fit even with portable metadata and
    // no optional delta descriptors; it does not depend on a temporary path.
    assert_eq!(MAX_FRAME_SIZE, 1024 * 1024);
    assert!(serde_json::to_vec(&names).unwrap().len() as u64 > MAX_FRAME_SIZE);
    for (index, name) in (0..FILES).zip(&names) {
        std::fs::write(source.join(name), index.to_be_bytes()).unwrap();
    }
    let config = TransferConfig {
        enable_delta: false,
        metadata_policy: MetadataPolicy::portable(),
        accept_timeout: Duration::from_secs(120),
        idle_timeout: Duration::from_secs(120),
        ..TransferConfig::default()
    };
    let (address, receiver) = spawn_receiver_with_config(destination.clone(), config.clone());
    let sent = run_sender_with_config(address, source, config);
    let received = receiver.join().expect("large-directory receiver thread");
    let sent = sent.expect("negotiated large manifest and receipt must transfer");
    let received = received.expect("every large-directory entry must commit");
    assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert!(received.committed);
    assert_eq!(sent.files, FILES);
    assert_eq!(received.files, FILES);
    assert_eq!(sent.bytes_sent, u64::from(FILES) * 4);
    assert_eq!(received.bytes_received, u64::from(FILES) * 4);
    assert_eq!(sent.transfer_id, received.transfer_id);
    // This is the actual receiver-generated receipt, so a repair that chunks
    // only ObjectManifest still fails after publishing all of these files.
    let receipt_bytes = serde_json::to_vec(&sent.receipt).unwrap().len();
    assert!(receipt_bytes as u64 > MAX_FRAME_SIZE);
    let expected_paths: Vec<PathBuf> = names
        .iter()
        .map(|name| destination.join("project").join(name))
        .collect();
    assert_eq!(received.committed_paths, expected_paths);
    assert_eq!(
        sent.receipt.committed_paths,
        expected_paths
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
    );
    for (index, path) in (0..FILES).zip(&expected_paths) {
        assert_eq!(std::fs::read(path).unwrap(), index.to_be_bytes());
    }
    assert!(std::fs::read_dir(&destination).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".atp-staging-")
    }));
    eprintln!(
        "bead=asupersync-bi2462.63 scenario=large-directory-control-segmentation \
         files={FILES} payload_bytes={} receipt_json_bytes={receipt_bytes} \
         frame_limit={MAX_FRAME_SIZE} retained={}",
        u64::from(FILES) * 4,
        root.display(),
    );
    preserve_artifact_root(&root);
}

#[test]
fn oversized_optional_delta_manifest_falls_back_and_smaller_delta_still_reuses() {
    use asupersync::atp::object::MetadataPolicy;
    use asupersync::net::atp::transport_common::DeltaChunkWire;

    let root = unique_tmp("delta_manifest_budget");
    let source_dir = root.join("source");
    let destination = root.join("destination");
    std::fs::create_dir_all(&source_dir).unwrap();
    std::fs::create_dir_all(&destination).unwrap();
    // A long valid basename makes 65536 one-byte descriptors exceed the full
    // 16-MiB negotiated control budget while the actual file is only 64 KiB.
    let name = format!("{}.bin", "payload".repeat(13));
    let source = source_dir.join(&name);
    let mut payload: Vec<u8> = (0..65_536u32)
        .map(|index| ((index * 17 + index / 251) % 251) as u8)
        .collect();
    // Every actual descriptor has at least this many JSON bytes. Count one
    // using the public wire schema rather than allocating the declined list.
    let smallest_chunk = DeltaChunkWire {
        index: 0,
        entry_index: 0,
        rel_path: name.clone(),
        entry_offset: 0,
        stream_offset: 0,
        size_bytes: 1,
        content_id_hex: "00".repeat(32),
    };
    assert!(serde_json::to_vec(&smallest_chunk).unwrap().len() * payload.len() > 16 * 1024 * 1024,);
    std::fs::write(&source, &payload).unwrap();
    let send_and_verify = |chunk_size: usize, expected_bytes: u64, expected: &[u8]| {
        let config = TransferConfig {
            chunk_size,
            enable_delta: true,
            metadata_policy: MetadataPolicy::portable(),
            idle_timeout: std::time::Duration::from_secs(120),
            ..TransferConfig::default()
        };
        let (address, receiver) = spawn_receiver_with_config(destination.clone(), config.clone());
        let sent = run_sender_with_config(address, source.clone(), config);
        let received = receiver.join().unwrap().expect("verified receiver commit");
        let sent = sent.expect("bounded optional delta must not reject a valid full transfer");
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert!(received.committed);
        assert_eq!(sent.bytes_sent, expected_bytes);
        assert_eq!(received.bytes_received, expected_bytes);
        assert_eq!(std::fs::read(destination.join(&name)).unwrap(), expected);
    };

    send_and_verify(1, payload.len() as u64, &payload);
    // A repeated send must not advertise a truncated delta or claim no-op from
    // the partial chunks that happened to fit in the budget.
    send_and_verify(1, payload.len() as u64, &payload);
    // An admitted optional manifest still retains normal no-op and delta
    // behavior; this change must not globally disable the incremental path.
    send_and_verify(512, 0, &payload);
    payload[1500] ^= 0x7f;
    std::fs::write(&source, &payload).unwrap();
    send_and_verify(512, 512, &payload);
    preserve_artifact_root(&root);
}

#[test]
fn segmented_delta_manifest_and_request_transfer_only_missing_chunks_then_noop() {
    use asupersync::atp::object::MetadataPolicy;
    use asupersync::net::atp::protocol::frames::MAX_FRAME_SIZE;
    use asupersync::net::atp::transport_common::DeltaChunkWire;

    const CHUNKS: usize = 6000;
    const CHUNK_SIZE: usize = 32;
    let root = unique_tmp("segmented_delta");
    let source = root.join("chunks.bin");
    let destination = root.join("inbox");
    std::fs::create_dir(&destination).unwrap();
    let mut payload = vec![0x35_u8; CHUNKS * CHUNK_SIZE];
    for (index, chunk) in payload.chunks_exact_mut(CHUNK_SIZE).enumerate() {
        chunk[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
    }
    // Both the sender's full list and the receiver's 5999 missing descriptors
    // exceed one frame even at the smallest decimal field widths. Actual
    // hashes retain this same 64-character length. Distinct chunk indices in
    // the content prevent accidental CAS reuse from weakening the byte oracle.
    let smallest_chunk = DeltaChunkWire {
        index: 0,
        entry_index: 0,
        rel_path: "chunks.bin".into(),
        entry_offset: 0,
        stream_offset: 0,
        size_bytes: CHUNK_SIZE as u64,
        content_id_hex: "00".repeat(32),
    };
    let minimum_descriptor_bytes = serde_json::to_vec(&smallest_chunk).unwrap().len();
    assert!(u64::try_from(minimum_descriptor_bytes * (CHUNKS - 1)).unwrap() > MAX_FRAME_SIZE);
    let send_and_verify = |expected_bytes: u64, expected: &[u8]| {
        let config = TransferConfig {
            chunk_size: CHUNK_SIZE,
            enable_delta: true,
            metadata_policy: MetadataPolicy::portable(),
            idle_timeout: std::time::Duration::from_secs(120),
            ..TransferConfig::default()
        };
        let (address, receiver) = spawn_receiver_with_config(destination.clone(), config.clone());
        let sent = run_sender_with_config(address, source.clone(), config);
        let received = receiver.join().unwrap().expect("segmented delta receiver");
        let sent = sent.expect("segmented delta sender");
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert!(received.committed);
        assert_eq!(sent.files, 1);
        assert_eq!(received.files, 1);
        assert_eq!(sent.bytes_sent, expected_bytes);
        assert_eq!(received.bytes_received, expected_bytes);
        assert_eq!(sent.transfer_id, received.transfer_id);
        assert_eq!(
            std::fs::read(destination.join("chunks.bin")).unwrap(),
            expected
        );
    };

    std::fs::write(&source, &payload).unwrap();
    send_and_verify(payload.len() as u64, &payload);
    for chunk in payload.chunks_exact_mut(CHUNK_SIZE).skip(1) {
        chunk[CHUNK_SIZE - 1] ^= 0x80;
    }
    std::fs::write(&source, &payload).unwrap();
    // One shared chunk ensures a genuine delta is smaller than the full
    // object. The remaining request is nevertheless larger than one frame.
    send_and_verify(((CHUNKS - 1) * CHUNK_SIZE) as u64, &payload);
    send_and_verify(0, &payload);
    eprintln!(
        "bead=asupersync-bi2462.63 scenario=segmented-large-delta \
         chunks={CHUNKS} chunk_bytes={CHUNK_SIZE} full_bytes={} missing_bytes={} retained={}",
        payload.len(),
        (CHUNKS - 1) * CHUNK_SIZE,
        root.display(),
    );
    preserve_artifact_root(&root);
}

#[test]
fn single_file_roundtrip_is_byte_identical() {
    let root = unique_tmp("single");
    let src_dir = root.join("src");
    let dst_dir = root.join("dst");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&dst_dir).unwrap();

    let payload: Vec<u8> = (0..500_003u32).map(|i| (i % 251) as u8).collect();
    let src_file = src_dir.join("payload.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let (addr, recv_handle) = spawn_receiver(dst_dir.clone());
    let send = run_sender(addr, src_file).expect("send succeeds");
    let recv = recv_handle
        .join()
        .expect("receiver thread")
        .expect("receive succeeds");

    assert!(send.receipt.committed, "sender receipt must be committed");
    assert!(send.receipt.sha_ok && send.receipt.merkle_ok);
    assert_eq!(send.bytes_sent, payload.len() as u64);
    assert!(recv.committed);
    assert_eq!(recv.bytes_received, payload.len() as u64);

    let got = std::fs::read(dst_dir.join("payload.bin")).expect("received file");
    assert_eq!(got, payload, "received bytes must be identical");

    preserve_artifact_root(&root);
}

#[test]
fn directory_tree_roundtrip_preserves_structure_and_bytes() {
    let root = unique_tmp("dir");
    let src_dir = root.join("src");
    let dst_dir = root.join("dst");
    let tree = src_dir.join("project");
    std::fs::create_dir_all(tree.join("sub/deep")).unwrap();
    std::fs::create_dir_all(&dst_dir).unwrap();

    let files: &[(&str, &[u8])] = &[
        ("readme.txt", b"top-level file\n"),
        ("sub/a.bin", &[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ("sub/deep/b.dat", b"deep content with some length to it"),
    ];
    for (rel, bytes) in files {
        std::fs::write(tree.join(rel), bytes).unwrap();
    }

    let (addr, recv_handle) = spawn_receiver(dst_dir.clone());
    let send = run_sender(addr, tree.clone()).expect("send succeeds");
    let recv = recv_handle
        .join()
        .expect("receiver thread")
        .expect("receive succeeds");

    assert!(send.receipt.committed);
    assert_eq!(send.files, files.len() as u32);
    assert!(recv.committed);

    for (rel, bytes) in files {
        let got = std::fs::read(dst_dir.join("project").join(rel))
            .unwrap_or_else(|e| panic!("missing received {rel}: {e}"));
        assert_eq!(&got, bytes, "content mismatch for {rel}");
    }

    preserve_artifact_root(&root);
}

#[test]
fn sender_to_dead_port_fails_closed() {
    let root = unique_tmp("dead");
    std::fs::create_dir_all(&root).unwrap();
    let src_file = root.join("x.bin");
    std::fs::write(&src_file, b"unreachable").unwrap();

    // 127.0.0.1:1 is reserved and not listening.
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let result = run_sender(dead, src_file);
    assert!(
        result.is_err(),
        "sending to a dead port must fail, not report fake success"
    );

    preserve_artifact_root(&root);
}

#[test]
fn merkle_root_is_reported_and_stable() {
    // Identical content under identical layout must produce the same transfer id
    // + merkle root across runs (deterministic integrity anchor).
    fn send_once(label: &str) -> SendReport {
        let root = unique_tmp(label);
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src_file = src_dir.join("same.bin");
        std::fs::write(&src_file, b"deterministic-content").unwrap();
        let (addr, recv_handle) = spawn_receiver(dst_dir);
        let send = run_sender(addr, src_file).expect("send");
        let _ = recv_handle.join().expect("recv thread").expect("recv");
        preserve_artifact_root(&root);
        send
    }
    let a = send_once("stable_a");
    let b = send_once("stable_b");
    assert_eq!(a.merkle_root_hex, b.merkle_root_hex);
    assert_eq!(a.transfer_id, b.transfer_id);
    assert_eq!(a.merkle_root_hex.len(), 64);
}
