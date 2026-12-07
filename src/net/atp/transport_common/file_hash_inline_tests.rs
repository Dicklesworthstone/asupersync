use super::super::streaming::hash_file_streaming;
use super::*;

struct ShortReader<'a> {
    remaining: &'a [u8],
    max_read: usize,
    interruptions: usize,
    calls: usize,
}

impl Read for ShortReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interruptions != 0 {
            self.interruptions -= 1;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buffer.len().min(self.max_read).min(self.remaining.len());
        buffer[..n].copy_from_slice(&self.remaining[..n]);
        self.remaining = &self.remaining[n..];
        Ok(n)
    }
}

#[test]
fn short_reads_and_interruptions_conserve_bytes_across_batches() {
    for length in 0..=65 {
        let expected: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        for capacity in 1..=17 {
            for max_read in [1, 2, 3, 8] {
                let mut source = ShortReader {
                    remaining: &expected,
                    max_read,
                    interruptions: 3,
                    calls: 0,
                };
                let mut buffer = vec![0xa5; capacity];
                let mut actual = Vec::new();
                loop {
                    let previous_calls = source.calls;
                    let (n, eof) = read_bounded_chunk(&mut source, &mut buffer).unwrap();
                    assert!(source.calls - previous_calls <= MAX_READ_ATTEMPTS);
                    assert!(n <= capacity);
                    actual.extend_from_slice(&buffer[..n]);
                    if eof {
                        break;
                    }
                }
                assert_eq!(
                    actual, expected,
                    "len={length}, cap={capacity}, read={max_read}"
                );
            }
        }
    }
}

#[test]
fn interrupted_batch_exhaustion_is_not_eof() {
    let mut source = ShortReader {
        remaining: b"payload",
        max_read: 2,
        interruptions: MAX_READ_ATTEMPTS + 1,
        calls: 0,
    };
    let mut buffer = [0xa5; 16];
    assert_eq!(
        read_bounded_chunk(&mut source, &mut buffer).unwrap(),
        (0, false)
    );
    assert_eq!(source.calls, MAX_READ_ATTEMPTS);
    assert_eq!(buffer, [0xa5; 16]);
    let (n, eof) = read_bounded_chunk(&mut source, &mut buffer).unwrap();
    assert!(eof);
    assert_eq!(&buffer[..n], b"payload");
}

#[test]
fn short_read_attempt_limit_returns_only_the_valid_prefix() {
    let expected = vec![0x7b; MAX_READ_ATTEMPTS + 10];
    let mut source = ShortReader {
        remaining: &expected,
        max_read: 1,
        interruptions: 0,
        calls: 0,
    };
    let mut buffer = vec![0xa5; expected.len() + 1];
    assert_eq!(
        read_bounded_chunk(&mut source, &mut buffer).unwrap(),
        (MAX_READ_ATTEMPTS, false)
    );
    assert_eq!(&buffer[..MAX_READ_ATTEMPTS], &expected[..MAX_READ_ATTEMPTS]);
    assert_eq!(buffer[MAX_READ_ATTEMPTS], 0xa5);
}

#[test]
fn partial_read_error_does_not_become_success() {
    struct FailingReader(bool);
    impl Read for FailingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.0 = true;
            buffer[0] = 42;
            Ok(1)
        }
    }
    let error = read_bounded_chunk(&mut FailingReader(false), &mut [0; 8]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn empty_buffer_is_rejected_before_reading() {
    let mut source = ShortReader {
        remaining: b"nonempty",
        max_read: 1,
        interruptions: 0,
        calls: 0,
    };
    let error = read_bounded_chunk(&mut source, &mut []).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(source.calls, 0);
}

#[test]
fn real_file_batches_reuse_storage_bound_work_and_close_at_eof() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source");
    for length in [0, 1, 7, 8, 9, 16, 17, 33, MAX_BATCH_BYTES + 1] {
        let bytes: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let capacity = if length > 33 { 2 * MAX_BATCH_BYTES } else { 8 };
        let mut state = HashState::open(path.clone(), capacity).unwrap();
        let allocation = state.buffer.as_ptr();
        assert_eq!(state.buffer.len(), capacity.min(MAX_BATCH_BYTES));
        let mut batches = 0;
        while state.file.is_some() {
            let before = state.size;
            state = state.read_batch().unwrap();
            batches += 1;
            assert!(state.size - before <= MAX_BATCH_BYTES as u64);
            assert_eq!(state.buffer.as_ptr(), allocation);
        }
        if length < 8 {
            assert_eq!(batches, 1, "a short file completes in the opening job");
        }
        let digest = state.finish();
        let expected_sha: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(digest.0, length as u64);
        assert_eq!(digest.1, ObjectId::content(ContentId::from_bytes(&bytes)));
        assert_eq!(digest.2, expected_sha);
    }
}

#[test]
fn public_hash_matches_independent_digests_at_batch_boundaries() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source");
    futures_lite::future::block_on(async {
        for (length, capacity) in [
            (0, 1),
            (1, 1),
            (37, 7),
            (257, 1),
            (257, 7),
            (MAX_BATCH_BYTES - 1, MAX_BATCH_BYTES),
            (MAX_BATCH_BYTES, MAX_BATCH_BYTES),
            (MAX_BATCH_BYTES + 1, MAX_BATCH_BYTES),
            (2 * MAX_BATCH_BYTES + 17, 2 * MAX_BATCH_BYTES),
        ] {
            let bytes: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
            std::fs::write(&path, &bytes).unwrap();
            let mut scratch = vec![0xa5; capacity];
            let digest = hash_file_streaming(&path, &mut scratch).await.unwrap();
            let expected_sha: [u8; 32] = Sha256::digest(&bytes).into();
            assert_eq!(digest.0, length as u64, "len={length}, cap={capacity}");
            assert_eq!(digest.1, ObjectId::content(ContentId::from_bytes(&bytes)));
            assert_eq!(digest.2, expected_sha);
        }
    });
}

#[test]
fn public_hash_rejects_empty_scratch_instead_of_hashing_empty_prefix() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("nonempty");
    std::fs::write(&path, b"must not silently become an empty digest").unwrap();
    let error = futures_lite::future::block_on(hash_file_streaming(&path, &mut [])).unwrap_err();
    assert!(error.message().contains("buffer must not be empty"));
    assert!(error.message().contains(&path.display().to_string()));
}

#[test]
fn public_hash_preserves_path_errors_and_io_authority() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source");
    std::fs::write(&path, b"payload").unwrap();
    let cx = crate::cx::Cx::for_testing().restrict::<crate::cx::cap::None>();
    let mut scratch = [0; 16];
    let error =
        futures_lite::future::block_on(cx.with_ambient(hash_file_streaming(&path, &mut scratch)))
            .unwrap_err();
    assert!(error.message().contains("[ASUP-E009]"));
    assert!(error.message().contains(&path.display().to_string()));
    let missing = root.path().join("missing");
    let error =
        futures_lite::future::block_on(hash_file_streaming(&missing, &mut scratch)).unwrap_err();
    assert!(error.message().contains(&missing.display().to_string()));
    let digest = futures_lite::future::block_on(hash_file_streaming(&path, &mut scratch)).unwrap();
    assert_eq!(
        digest.0, 7,
        "restriction must not leak into the next caller"
    );
}

#[test]
fn reused_file_verification_hashes_exact_bytes_in_bounded_batches() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reused");
    for length in [0, 1, MAX_BATCH_BYTES, 2 * MAX_BATCH_BYTES + 17] {
        let bytes: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let digest = Sha256::digest(&bytes).into();
        let mut state = HashState::open_reused(path.clone(), length as u64, digest).unwrap();
        let allocation = state.buffer.as_ptr();
        assert_eq!(state.buffer.len(), MAX_BATCH_BYTES);
        while state.file.is_some() {
            let before = state.size;
            state = state.read_batch().unwrap();
            assert!(state.size - before <= MAX_BATCH_BYTES as u64);
            assert_eq!(state.buffer.as_ptr(), allocation);
        }
        assert_eq!(state.size, length as u64);
        futures_lite::future::block_on(verify_reused_file_batched(&path, length as u64, digest))
            .unwrap();
    }
}

#[test]
fn reused_file_verification_refuses_wrong_manifest_length_or_digest() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reused");
    let bytes = b"durable but must match the manifest";
    std::fs::write(&path, bytes).unwrap();
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut wrong_digest = digest;
    wrong_digest[0] ^= 1;
    for (size, expected) in [
        (bytes.len() as u64 - 1, digest),
        (bytes.len() as u64 + 1, digest),
        (bytes.len() as u64, wrong_digest),
    ] {
        let error =
            futures_lite::future::block_on(verify_reused_file_batched(&path, size, expected))
                .unwrap_err();
        assert!(error.message().contains("reused destination"));
        assert!(error.message().contains(&path.display().to_string()));
    }
}

#[cfg(unix)]
#[test]
fn reused_file_verification_rejects_mutation_after_the_synced_batch() {
    use std::io::{Seek as _, Write as _};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reused");
    let bytes = vec![0x71; MAX_BATCH_BYTES + 17];
    std::fs::write(&path, &bytes).unwrap();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let state = HashState::open_reused(path.clone(), bytes.len() as u64, digest)
        .unwrap()
        .read_batch()
        .unwrap();
    assert_eq!(state.size, MAX_BATCH_BYTES as u64);
    assert!(state.file.is_some());
    let mut writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    // Modify bytes already hashed. The final digest alone would still match;
    // the retained descriptor's change metadata must reject this proof.
    writer.seek(io::SeekFrom::Start(0)).unwrap();
    writer.write_all(b"x").unwrap();
    let later = writer.metadata().unwrap().modified().unwrap() + std::time::Duration::from_secs(2);
    writer.set_modified(later).unwrap();
    let result = state.read_batch();
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
}

#[test]
fn reused_file_verification_keeps_the_callers_io_authority() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reused");
    let bytes = b"payload";
    std::fs::write(&path, bytes).unwrap();
    let digest = Sha256::digest(bytes).into();
    let cx = crate::cx::Cx::for_testing().restrict::<crate::cx::cap::None>();
    let error = futures_lite::future::block_on(cx.with_ambient(verify_reused_file_batched(
        &path,
        bytes.len() as u64,
        digest,
    )))
    .unwrap_err();
    assert!(error.message().contains("[ASUP-E009]"));
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}
