//! Differential tests against libzstd 1.5.7, a dev-only oracle (owner decision
//! 2026-10-13, br-asupersync-t1fblr.11): libzstd decodes every frame this crate
//! writes, this crate decodes every frame libzstd writes at every level, and
//! what this crate accepts of 10,000 damaged frames, libzstd decodes to the same
//! bytes.

use asupersync_zstd::{DecodeLimits, EncodeParams, Level, decode_all, encode_all};

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next()).unwrap_or(0) % bound.max(1)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Words from a vocabulary of `words` entries.
fn text(seed: u64, len: usize, words: usize) -> Vec<u8> {
    let vocabulary: Vec<String> = (0..words)
        .map(|i| format!("w{i}{} ", "xyz".repeat(i % 4)))
        .collect();
    let mut rng = Lcg(seed);
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        out.extend_from_slice(vocabulary[rng.below(words)].as_bytes());
    }
    out.truncate(len);
    out
}

/// Copies of earlier bytes at random distances, with noise between them.
fn copies(seed: u64, len: usize, max_distance: usize) -> Vec<u8> {
    let mut rng = Lcg(seed);
    let mut out: Vec<u8> = (0..64).map(|_| rng.byte()).collect();
    while out.len() < len {
        let back = 1 + rng.below(max_distance.min(out.len()));
        let run = 3 + rng.below(80);
        let start = out.len() - back;
        for k in 0..run {
            let byte = out[start + k % back];
            out.push(byte);
        }
        for _ in 0..rng.below(4) {
            out.push(rng.byte());
        }
    }
    out.truncate(len);
    out
}

fn noise(seed: u64, len: usize, mask: u8) -> Vec<u8> {
    let mut rng = Lcg(seed);
    (0..len).map(|_| rng.byte() & mask).collect()
}

/// Inputs that reach every encoder path: empty and tiny inputs, every
/// literals header size, block boundaries, multi-block frames with distant
/// repeats, skewed and uniform alphabets, runs and incompressible data.
fn inputs() -> Vec<(String, Vec<u8>)> {
    let mut all = vec![
        ("empty".to_string(), Vec::new()),
        ("one".to_string(), vec![42]),
        ("zeros 1000".to_string(), vec![0; 1000]),
        ("zeros 300k".to_string(), vec![0; 300_000]),
        ("every byte".to_string(), (0..=255_u8).collect()),
    ];
    for (index, len) in [
        5, 31, 32, 63, 64, 255, 256, 1023, 1024, 4095, 4096, 16_383, 16_384,
    ]
    .into_iter()
    .enumerate()
    {
        let seed = u64::try_from(index).unwrap_or(0);
        all.push((format!("text {len}"), text(seed, len, 40)));
        all.push((format!("noise {len}"), noise(seed + 100, len, 0xFF)));
    }
    for (name, data) in [
        ("text 128 KiB - 1", text(7, 128 * 1024 - 1, 200)),
        ("text 128 KiB", text(7, 128 * 1024, 200)),
        ("text 128 KiB + 1", text(7, 128 * 1024 + 1, 200)),
        ("text 1 MiB", text(8, 1 << 20, 500)),
        ("copies near", copies(9, 400_000, 2_000)),
        ("copies far", copies(10, 900_000, 600_000)),
        ("7-bit noise", noise(11, 50_000, 0x7F)),
        ("4-bit noise", noise(12, 50_000, 0x0F)),
        ("uniform 128", (0..128_u8).cycle().take(20_000).collect()),
        ("noise 300k", noise(13, 300_000, 0xFF)),
    ] {
        all.push((name.to_string(), data));
    }
    all
}

#[test]
fn libzstd_decodes_every_fast_frame() {
    check_encoded_frames(Level::Fast);
}

#[test]
fn libzstd_decodes_every_double_fast_frame() {
    check_encoded_frames(Level::DoubleFast);
}

/// Stored frames: the shared inputs, sizes around every multiple of the block
/// size up to 1 MiB, and 200 sizes anywhere below (br-asupersync-t1fblr.15).
#[test]
fn both_decoders_read_every_stored_frame() {
    const BLOCK: usize = 128 * 1024;
    check_encoded_frames(Level::Store);
    let random = noise(301, 8 * BLOCK + 1, 0xFF);
    let zeros = vec![0; random.len()];
    let mut rng = Lcg(302);
    let sizes = (1..=8)
        .flat_map(|blocks| [blocks * BLOCK - 1, blocks * BLOCK, blocks * BLOCK + 1])
        .chain((0..200).map(|_| rng.below(8 * BLOCK)));
    for len in sizes {
        for data in [&random[..len], &zeros[..len]] {
            let params = EncodeParams::new(Level::Store).with_checksum(len.is_multiple_of(2));
            let frame = encode_all(data, &params);
            let ours = decode_all(&frame, &DecodeLimits::new(len))
                .unwrap_or_else(|error| panic!("{len} bytes: {error}"));
            assert!(ours == data, "{len} bytes: other bytes");
            let theirs = zstd::bulk::decompress(&frame, len.max(1))
                .unwrap_or_else(|error| panic!("{len} bytes: libzstd: {error}"));
            assert!(theirs == data, "{len} bytes: libzstd decoded other bytes");
        }
    }
}

fn check_encoded_frames(level: Level) {
    for (name, data) in inputs() {
        for checksum in [true, false] {
            let params = EncodeParams::new(level).with_checksum(checksum);
            let frame = encode_all(&data, &params);
            let decoded = zstd::bulk::decompress(&frame, data.len().max(1))
                .unwrap_or_else(|error| panic!("{name} (checksum {checksum}): libzstd: {error}"));
            assert!(
                decoded == data,
                "{name} (checksum {checksum}): libzstd decoded other bytes"
            );
            let mut streamed = Vec::new();
            zstd::stream::copy_decode(&frame[..], &mut streamed)
                .unwrap_or_else(|error| panic!("{name}: libzstd streaming: {error}"));
            assert!(
                streamed == data,
                "{name}: libzstd streaming decoded other bytes"
            );
        }
    }
}

#[test]
fn every_libzstd_level_decodes() {
    for (name, data) in inputs() {
        // The high levels (lazy and optimal parsing, larger tables) run only on
        // the smaller inputs: libzstd builds unoptimized in the test profile.
        let levels: &[i32] = if data.len() <= 64 * 1024 {
            &[-5, -1, 1, 3, 9, 19]
        } else {
            &[-5, -1, 1, 3]
        };
        for &level in levels {
            let frame = zstd::bulk::compress(&data, level).expect("libzstd compress");
            let decoded = decode_all(&frame, &DecodeLimits::new(data.len()));
            assert!(
                decoded.as_deref() == Ok(&data[..]),
                "{name} at level {level}: {:?}",
                decoded.err()
            );
        }
        let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).expect("encoder");
        encoder.include_checksum(true).expect("checksum flag");
        encoder.include_dictid(true).expect("dictid flag");
        std::io::Write::write_all(&mut encoder, &data).expect("write");
        let frame = encoder.finish().expect("finish");
        let decoded = decode_all(&frame, &DecodeLimits::new(data.len()));
        assert!(
            decoded.as_deref() == Ok(&data[..]),
            "{name} streamed with checksum: {:?}",
            decoded.err()
        );
    }
}

/// Damaged frames: this decoder never panics, and what it accepts, libzstd
/// accepts too and decodes to the same bytes. The other way round there is no
/// such rule: this decoder refuses windows above its limit.
#[test]
fn damaged_frames_never_disagree() {
    const CAPACITY: usize = 1 << 20;
    let mut rng = Lcg(77);
    let sources: Vec<Vec<u8>> = inputs()
        .into_iter()
        .map(|(_, data)| data)
        .filter(|data| data.len() <= 64 * 1024)
        .collect();
    let mut accepted = 0;
    for round in 0..10_000 {
        let data = &sources[rng.below(sources.len())];
        let mut frame = if round % 2 == 0 {
            zstd::bulk::compress(data, 1 + i32::try_from(rng.below(3)).unwrap_or(0))
                .expect("libzstd compress")
        } else {
            encode_all(data, &EncodeParams::new(Level::Fast))
        };
        for _ in 0..=rng.below(3) {
            let at = rng.below(frame.len());
            match rng.below(3) {
                0 => frame[at] ^= 1 << rng.below(8),
                1 => frame[at] = rng.byte(),
                _ => frame.truncate(at.max(1)),
            }
        }
        if let Ok(ours) = decode_all(&frame, &DecodeLimits::new(CAPACITY)) {
            accepted += 1;
            let theirs = zstd::bulk::decompress(&frame, CAPACITY).unwrap_or_else(|error| {
                panic!("round {round}: libzstd refuses a frame that this decoder accepts: {error}")
            });
            assert!(
                ours == theirs,
                "round {round}: decoders disagree on a damaged frame"
            );
        }
    }
    assert!(accepted > 0, "some damaged frames should still decode");
}

#[test]
fn double_fast_reuses_literal_tables_across_raw_blocks() {
    const BLOCK: usize = 128 * 1024;
    let mut plain = noise(101, BLOCK, 0x7f);
    plain.extend(noise(102, BLOCK, 0xff));
    plain.extend(noise(103, BLOCK, 0x7f));
    plain.extend(noise(104, BLOCK, 0x7f).into_iter().map(|b| b | 0x80));
    let frame = encode_all(&plain, &EncodeParams::new(Level::DoubleFast));
    assert_eq!(zstd::bulk::decompress(&frame, plain.len()).unwrap(), plain);
    assert_eq!(
        decode_all(&frame, &DecodeLimits::new(plain.len())).unwrap(),
        plain
    );

    // Single-segment frame with four-byte content size.
    assert_eq!(frame[4], 0xa4);
    let mut pos = 9;
    for literal_kind in [Some(2), None, Some(3), Some(2)] {
        let header = u32::from_le_bytes([frame[pos], frame[pos + 1], frame[pos + 2], 0]);
        pos += 3;
        if let Some(kind) = literal_kind {
            assert_eq!((header >> 1) & 3, 2);
            assert_eq!(frame[pos] & 3, kind);
        } else {
            assert_eq!((header >> 1) & 3, 0, "the intervening block must be raw");
        }
        pos += (header >> 3) as usize;
    }
    assert_eq!(pos + 4, frame.len());
}

#[test]
fn libzstd_decodes_shifted_long_distance_copies() {
    use asupersync_zstd::LongDistanceWindow;

    let mut plain = noise(55, (4 << 20) + 137, 0xff);
    plain.extend_from_within(51..(2 << 20) + 51);
    let level = Level::LongDistance(LongDistanceWindow::from_log(23).unwrap());
    let frame = encode_all(&plain, &EncodeParams::new(level));
    assert!(frame.len() < plain.len() - (1 << 20));
    let mut decoded = Vec::new();
    zstd::stream::copy_decode(&frame[..], &mut decoded).unwrap();
    assert_eq!(decoded, plain);
}

/// Compressed sizes stay within 5 % of libzstd at the same level, on the kinds
/// of data that compression is for (br-asupersync-t1fblr.21 and .22): source
/// code, JSON lines, a log and a program, as one frame and as the 64 KiB frames
/// of a streamed response.
#[test]
fn compressed_sizes_stay_near_libzstd() {
    use std::fmt::Write as _;

    const LEN: usize = 1 << 20;
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = std::fs::read_dir(manifest.join("src"))
        .expect("the sources of this crate")
        .map(|entry| entry.expect("a folder entry").path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    let mut sources = Vec::new();
    for file in files {
        sources.extend(std::fs::read(file).expect("a source file"));
    }
    let program = std::env::current_exe().expect("this program");
    let mut program = std::fs::read(program).expect("the bytes of this program");
    program.truncate(LEN);

    let mut rng = Lcg(401);
    let (mut json, mut log) = (String::new(), String::new());
    let mut id = 0;
    while json.len() < LEN || log.len() < LEN {
        id += 1 + rng.below(3);
        let status = ["ok", "ok", "ok", "retried", "failed"][rng.below(5)];
        let region = ["us-east-1", "eu-west-1", "ap-south-1"][rng.below(3)];
        let (user, micros) = (rng.below(5_000), rng.below(900_000));
        writeln!(
            json,
            r#"{{"id":{id},"user":"user-{user:05}","region":"{region}","status":"{status}","duration_us":{micros}}}"#
        )
        .expect("a line");
        writeln!(
            log,
            "2026-12-30T{:02}:{:02}:{:02}.{:03}Z INFO worker-{} request {:08x} for user-{user:05} {status} in {} ms",
            id / 90_000 % 24,
            id / 1_500 % 60,
            id / 25 % 60,
            rng.below(1_000),
            rng.below(16),
            rng.next(),
            micros / 1_000,
        )
        .expect("a line");
    }

    let mut wrong = Vec::new();
    for (name, data) in [
        ("source code", sources.as_slice()),
        ("JSON lines", &json.as_bytes()[..LEN]),
        ("log", &log.as_bytes()[..LEN]),
        ("program", program.as_slice()),
    ] {
        for (level, reference) in [(Level::Fast, 1), (Level::DoubleFast, 3)] {
            for frame_size in [LEN, 64 * 1024] {
                let (mut ours, mut theirs) = (0, 0);
                for content in data.chunks(frame_size) {
                    let frame = encode_all(content, &EncodeParams::new(level).with_checksum(false));
                    assert!(
                        decode_all(&frame, &DecodeLimits::new(content.len())).as_deref()
                            == Ok(content),
                        "{name} at {level:?}: other bytes"
                    );
                    ours += frame.len();
                    theirs += zstd::bulk::compress(content, reference)
                        .expect("libzstd compress")
                        .len();
                }
                let row = format!(
                    "{name}, {} bytes in frames of {frame_size}: {level:?} {ours}, libzstd level {reference} {theirs}",
                    data.len()
                );
                eprintln!("{row}");
                if ours * 100 > theirs * 105 {
                    wrong.push(row);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "more than 5 % larger: {wrong:#?}");
}
