//! Zstandard frame encoding: stored frames ([`Level::Store`], stage E0,
//! br-asupersync-t1fblr.15) and compressed ones ([`Level::Fast`], stage E1,
//! br-asupersync-t1fblr.19-.21).

use crate::dictionary_encoder::DictionaryEncoder;
use crate::huffman::HuffmanCode;
use crate::literals::encode_literals;
use crate::long_distance::LongDistanceFinder;
use crate::matcher::{DoubleFastFinder, Match, MatchFinder};
use crate::sequences::{
    EncodedSequence, EncoderTables, encode_sequences_with_history, offset_value,
};
use crate::xxhash64::xxh64;

/// The largest block (Block_Maximum_Size with a window of at least 128 KiB).
const MAX_BLOCK: usize = 128 * 1024;

/// Content up to this size is written as a single-segment frame (its window
/// is the content size, which the 8 MiB default decode limit accepts).
const SINGLE_SEGMENT_MAX: usize = 8 << 20;

/// Maximum backward distance for long-distance matching, in powers of two.
/// Construct this from a receiver's supported window log before encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongDistanceWindow(u8);

impl LongDistanceWindow {
    /// Use a window of 2 through 128 MiB (logs 21 through 27).
    #[must_use]
    pub const fn from_log(log: u8) -> Option<Self> {
        if log >= 21 && log <= 27 {
            Some(Self(log))
        } else {
            None
        }
    }

    /// Base-two logarithm of the maximum match distance in bytes.
    #[must_use]
    pub const fn log(self) -> u8 {
        self.0
    }
}

/// How hard the encoder works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Level {
    /// No compression: raw blocks, or RLE blocks for runs of one byte.
    Store,
    /// Greedy matching through one hash table over a 1 MiB window, Huffman
    /// literals and FSE-coded sequences. A block that does not shrink is
    /// stored raw.
    Fast,
    /// Two hash tables search for long and short matches over a 1 MiB
    /// window. One-byte lookahead can skip a short match for a longer one.
    DoubleFast,
    /// Double-fast matching plus a sparse index of distant repeated regions.
    /// The frame never requests a window larger than the supplied bound.
    LongDistance(LongDistanceWindow),
}

/// Encoder settings, built with [`Self::new`] and the `with_*` methods.
///
/// The struct is `#[non_exhaustive]`, so later settings (dictionaries,
/// long-distance matching, window sizes) can be added without breaking
/// callers, and a struct literal does not compile outside this crate:
///
/// ```compile_fail,E0639
/// use asupersync_zstd::{EncodeParams, Level};
/// let params = EncodeParams { level: Level::Fast, checksum: false };
/// ```
///
/// ```
/// use asupersync_zstd::{EncodeParams, Level};
/// let params = EncodeParams::new(Level::Fast).with_checksum(false);
/// assert!(!params.checksum);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncodeParams {
    /// The compression level.
    pub level: Level,
    /// Append the XXH64 content checksum.
    pub checksum: bool,
}

impl EncodeParams {
    /// `level` with the content checksum on.
    #[must_use]
    pub const fn new(level: Level) -> Self {
        Self {
            level,
            checksum: true,
        }
    }

    /// These settings with the XXH64 content checksum on or off.
    #[must_use]
    pub const fn with_checksum(mut self, checksum: bool) -> Self {
        self.checksum = checksum;
        self
    }
}

/// Encodes `input` as one Zstandard frame that declares its content size.
pub fn encode_all(input: &[u8], params: &EncodeParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / MAX_BLOCK * 3 + 32);
    encode_into(input, params, &mut out);
    out
}

/// Appends one Zstandard frame encoding `input` to `out`.
pub fn encode_into(input: &[u8], params: &EncodeParams, out: &mut Vec<u8>) {
    encode_with_limit(input, *params, u8::MAX, None, out);
}

/// Encodes a single frame that a receiver with a `2^max_window_log` window
/// can decode.
///
/// The content size is still the size of the entire input.
/// Windows smaller than 1 KiB can represent only single-segment frames;
/// returns `None` if the input cannot fit in such a frame.
pub fn encode_all_with_window(
    input: &[u8],
    params: &EncodeParams,
    max_window_log: u8,
) -> Option<Vec<u8>> {
    encode_with_window(input, *params, max_window_log, None)
}

pub fn encode_with_window(
    input: &[u8],
    params: EncodeParams,
    max_window_log: u8,
    dictionary: Option<&DictionaryEncoder>,
) -> Option<Vec<u8>> {
    if max_window_log < 10 && input.len() > 1_usize << max_window_log {
        return None;
    }
    let mut out = Vec::new();
    encode_with_limit(input, params, max_window_log, dictionary, &mut out);
    Some(out)
}

pub fn encode_with_limit(
    input: &[u8],
    params: EncodeParams,
    max_window_log: u8,
    dictionary: Option<&DictionaryEncoder>,
    out: &mut Vec<u8>,
) {
    let strategy_log = match params.level {
        Level::Store => 17,
        Level::Fast | Level::DoubleFast => 20,
        Level::LongDistance(window) => window.log(),
    };
    let log = strategy_log.min(max_window_log.max(10));
    let window = 1_usize << log;
    let max_single = SINGLE_SEGMENT_MAX.min(1_usize << max_window_log.min(23));
    let max_single = if matches!(params.level, Level::LongDistance(_)) {
        max_single.min(window)
    } else {
        max_single
    };
    write_frame_header(
        input.len(),
        params.checksum,
        (log - 10) << 3,
        max_single,
        dictionary.map_or(0, |d| d.dictionary().id()),
        out,
    );
    match params.level {
        Level::Store => store_blocks(input, window.min(MAX_BLOCK), out),
        Level::Fast => {
            let mut finder = MatchFinder::new(input.len());
            compressed_blocks(
                input,
                out,
                params,
                window,
                dictionary,
                |start, end, floor, matches| {
                    finder.find(input, start, end, floor, matches);
                },
            );
        }
        Level::LongDistance(_) if log > 20 => {
            let mut finder = LongDistanceFinder::new(input.len());
            compressed_blocks(
                input,
                out,
                params,
                window,
                dictionary,
                |start, end, _, matches| {
                    finder.find(input, start, end, window, matches);
                },
            );
        }
        Level::DoubleFast | Level::LongDistance(_) => {
            let mut finder = DoubleFastFinder::new();
            compressed_blocks(
                input,
                out,
                params,
                window,
                dictionary,
                |start, end, floor, matches| {
                    finder.find(input, start, end, floor, matches);
                },
            );
        }
    }
    if params.checksum {
        let checksum = u32::try_from(xxh64(input, 0) & 0xFFFF_FFFF).unwrap_or(0);
        out.extend_from_slice(&checksum.to_le_bytes());
    }
}

/// The frame header for `len` bytes of content. Content up to the supplied
/// single-segment limit uses its size as the window; larger content declares
/// `window_descriptor`.
fn write_frame_header(
    len: usize,
    checksum: bool,
    window_descriptor: u8,
    single_segment_max: usize,
    dictionary_id: u32,
    out: &mut Vec<u8>,
) {
    let single_segment = len <= single_segment_max;
    let len64 = u64::try_from(len).unwrap_or(u64::MAX);
    let (size_flag, size_bytes): (u8, Vec<u8>) = if single_segment && len < 256 {
        (0, vec![u8::try_from(len).unwrap_or(0)])
    } else if (256..65_536 + 256).contains(&len) {
        let stored = u16::try_from(len - 256).unwrap_or(u16::MAX);
        (1, stored.to_le_bytes().to_vec())
    } else if let Ok(small) = u32::try_from(len64) {
        (2, small.to_le_bytes().to_vec())
    } else {
        (3, len64.to_le_bytes().to_vec())
    };
    let (dict_flag, width) = match dictionary_id {
        0 => (0, 0),
        1..=255 => (1, 1),
        256..=65535 => (2, 2),
        _ => (3, 4),
    };
    let descriptor = dict_flag
        | (size_flag << 6)
        | if single_segment { 0x20 } else { 0 }
        | if checksum { 0x04 } else { 0 };
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, descriptor]);
    if !single_segment {
        out.push(window_descriptor);
    }
    out.extend_from_slice(&dictionary_id.to_le_bytes()[..width]);
    out.extend_from_slice(&size_bytes);
}

/// A 3-byte block header.
fn write_block_header(size: usize, block_type: u32, last: bool, out: &mut Vec<u8>) {
    let header = (u32::try_from(size).unwrap_or(0) << 3) | (block_type << 1) | u32::from(last);
    out.extend_from_slice(&header.to_le_bytes()[..3]);
}

/// Raw blocks, or RLE blocks where a block is one repeated byte.
fn store_blocks(input: &[u8], block_size: usize, out: &mut Vec<u8>) {
    let mut blocks = input.chunks(block_size).peekable();
    if blocks.peek().is_none() {
        // An empty frame still carries one (empty, last) raw block.
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
    }
    while let Some(block) = blocks.next() {
        let last = blocks.peek().is_none();
        let first = block.first().copied().unwrap_or(0);
        if block.len() > 1 && block.iter().all(|&byte| byte == first) {
            write_block_header(block.len(), 1, last, out);
            out.push(first);
        } else {
            write_block_header(block.len(), 0, last, out);
            out.extend_from_slice(block);
        }
    }
}

/// Offsets and entropy tables from emitted compressed blocks in this frame.
struct BlockHistory {
    offsets: [usize; 3],
    literals: Option<HuffmanCode>,
    sequences: EncoderTables,
}

impl BlockHistory {
    fn commit(&mut self, next: Self, level: Level) {
        self.offsets = next.offsets;
        if matches!(level, Level::DoubleFast | Level::LongDistance(_)) {
            if next.literals.is_some() {
                self.literals = next.literals;
            }
            self.sequences.apply(next.sequences);
        }
    }
}

/// Compressed blocks of at most [`MAX_BLOCK`] bytes; a block whose
/// compressed form is not smaller is stored raw (and leaves the repeat
/// offsets as they were, as the decoder does).
fn compressed_blocks(
    input: &[u8],
    out: &mut Vec<u8>,
    params: EncodeParams,
    window: usize,
    dictionary: Option<&DictionaryEncoder>,
    mut find: impl FnMut(usize, usize, usize, &mut Vec<Match>),
) {
    let mut history = BlockHistory {
        offsets: dictionary
            .and_then(|d| d.dictionary().initial())
            .map_or([1, 4, 8], |(_, _, offsets)| *offsets),
        literals: None,
        sequences: EncoderTables::default(),
    };
    let mut matches = Vec::new();
    let mut merged = Vec::new();
    let mut body = Vec::new();
    let mut pos = 0_usize;
    loop {
        let end = pos.saturating_add(window.min(MAX_BLOCK)).min(input.len());
        let last = end >= input.len();
        let compressed = if end > pos {
            find(pos, end, end.saturating_sub(window), &mut matches);
            if let Some(dictionary) = dictionary.filter(|_| pos <= window) {
                dictionary.add_matches(input, pos, end, window, &matches, &mut merged);
                std::mem::swap(&mut matches, &mut merged);
            }
            compress_block(&input[pos..end], &history, &matches, &mut body)
        } else {
            None
        };
        match compressed {
            Some(next) if body.len() < end - pos => {
                write_block_header(body.len(), 2, last, out);
                out.extend_from_slice(&body);
                history.commit(next, params.level);
            }
            _ => {
                write_block_header(end - pos, 0, last, out);
                out.extend_from_slice(&input[pos..end]);
            }
        }
        pos = end;
        if last {
            break;
        }
    }
}

/// Encodes one block and returns its updated offsets and any newly described tables.
fn compress_block(
    src: &[u8],
    history: &BlockHistory,
    matches: &[Match],
    body: &mut Vec<u8>,
) -> Option<BlockHistory> {
    let mut rep = history.offsets;
    body.clear();
    let mut literals = Vec::with_capacity(src.len());
    let mut sequences = Vec::with_capacity(matches.len());
    let mut pos = 0;
    for found in matches {
        literals.extend_from_slice(&src[pos..pos + found.literals_length]);
        pos += found.literals_length + found.length;
        let (value, next_rep) = offset_value(found.offset, found.literals_length, rep);
        rep = next_rep;
        sequences.push(EncodedSequence {
            literals_length: u32::try_from(found.literals_length).ok()?,
            offset_value: u32::try_from(value).ok()?,
            match_length: u32::try_from(found.length).ok()?,
        });
    }
    literals.extend_from_slice(&src[pos..]);
    let literals = encode_literals(&literals, history.literals.as_ref(), body);
    let sequences = encode_sequences_with_history(&sequences, &history.sequences, body)?;
    Some(BlockHistory {
        offsets: rep,
        literals,
        sequences,
    })
}

#[cfg(test)]
mod tests {
    use super::{EncodeParams, Level, encode_all};
    use crate::frame::{DecodeLimits, decode_all};
    use crate::xxhash64::xxh64;

    const STORED: &str = include_str!("../tests/vectors/store_frames.txt");
    const FAST: &str = include_str!("../tests/vectors/fast_frames.txt");
    const CLI_FRAMES: &str = include_str!("../tests/vectors/frames_zstd_cli.txt");

    /// `with_checksum` sets the checksum and keeps the level.
    #[test]
    fn with_checksum_sets_only_the_checksum() {
        let fast = EncodeParams::new(Level::Fast);
        assert_eq!(
            (fast.level, fast.checksum),
            (Level::Fast, true),
            "new() keeps the checksum on"
        );
        let unchecked = fast.with_checksum(false);
        assert_eq!((unchecked.level, unchecked.checksum), (Level::Fast, false));
        assert_eq!(unchecked.with_checksum(true), fast);
    }

    fn lcg(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_be_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn long_distance_reuses_shifted_regions_only_inside_the_selected_window() {
        use super::LongDistanceWindow;
        use crate::DecodeError;

        assert!(LongDistanceWindow::from_log(20).is_none());
        assert!(LongDistanceWindow::from_log(28).is_none());
        let mut data = lcg(73, (3 << 20) + 47);
        let copy = 17..(1 << 20) + 17;
        data.extend_from_within(copy);
        let encode = |log| {
            let window = LongDistanceWindow::from_log(log).unwrap();
            encode_all(&data, &EncodeParams::new(Level::LongDistance(window)))
        };
        let narrow = encode(21);
        let wide = encode(22);
        assert!(wide.len() + (900 << 10) < narrow.len());
        for (frame, log) in [(&narrow, 21), (&wide, 22)] {
            let limits = DecodeLimits::new(data.len()).with_max_window(1 << log);
            assert_eq!(decode_all(frame, &limits).as_deref(), Ok(&data[..]));
            assert_eq!(
                decode_all(frame, &limits.with_max_window((1 << log) - 1)),
                Err(DecodeError::WindowTooLarge)
            );
        }
    }

    #[test]
    fn window_capped_frames_respect_block_sizes_and_offsets() {
        use super::{LongDistanceWindow, encode_all_with_window};
        let seed = lcg(42, 1500);
        let data = seed.repeat(96);
        for level in [
            Level::Store,
            Level::Fast,
            Level::DoubleFast,
            Level::LongDistance(LongDistanceWindow::from_log(23).unwrap()),
        ] {
            let params = EncodeParams::new(level);
            for log in [10, 11, 16, 19] {
                let frame = encode_all_with_window(&data, &params, log).unwrap();
                let limits = DecodeLimits::new(data.len()).with_max_window(1 << log);
                assert_eq!(decode_all(&frame, &limits).as_deref(), Ok(&data[..]));
                if log == 19 {
                    assert_eq!(frame, encode_all(&data, &params));
                }
            }
            assert!(encode_all_with_window(&seed[..513], &params, 9).is_none());
            let small = encode_all_with_window(&seed[..512], &params, 9).unwrap();
            assert_eq!(
                decode_all(&small, &DecodeLimits::new(512).with_max_window(512)).unwrap(),
                seed[..512]
            );
        }
    }

    fn input(name: &str) -> Vec<u8> {
        match name {
            "empty" => Vec::new(),
            "one-x" => b"x".to_vec(),
            "two-a" => b"aa".to_vec(),
            "lcg1x255" => lcg(1, 255),
            "lcg2x256" => lcg(2, 256),
            "zeros300" => vec![0; 300],
            "zeros128k+lcg5x1000" => {
                let mut data = vec![0; 128 * 1024];
                data.extend(lcg(5, 1000));
                data
            }
            other => panic!("unknown vector {other}"),
        }
    }

    #[test]
    fn matches_the_reference_checked_frames_byte_for_byte() {
        let mut seen = 0;
        for line in STORED.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let data = input(fields[0]);
            let params = EncodeParams {
                checksum: fields[1] == "1",
                ..EncodeParams::new(Level::Store)
            };
            let expected: Vec<u8> = (0..fields[2].len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&fields[2][i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(encode_all(&data, &params), expected, "{line}");
            seen += 1;
        }
        assert_eq!(seen, 14, "the stored-frame file must keep all 14 vectors");
    }

    #[test]
    fn round_trips_through_the_decoder_at_block_and_size_boundaries() {
        for len in [
            0,
            1,
            2,
            255,
            256,
            65_791,
            65_792,
            128 * 1024 - 1,
            128 * 1024,
            128 * 1024 + 1,
            300_000,
        ] {
            let data = lcg(len as u64 + 11, len);
            for checksum in [true, false] {
                let params = EncodeParams {
                    checksum,
                    ..EncodeParams::new(Level::Store)
                };
                let frame = encode_all(&data, &params);
                let limits = DecodeLimits {
                    require_content_size: true,
                    ..DecodeLimits::new(len)
                };
                assert_eq!(
                    decode_all(&frame, &limits).as_deref(),
                    Ok(&data[..]),
                    "len {len}"
                );
            }
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The content of the first reference frame cut from the corpus slice
    /// `slice` (labels in the CLI fixture are `slice:zstd-options`).
    fn corpus_slice(slice: &str) -> Vec<u8> {
        let line = CLI_FRAMES
            .lines()
            .filter(|line| !line.starts_with('#'))
            .find(|line| line.split(':').next() == Some(slice))
            .unwrap_or_else(|| panic!("no reference frame for {slice}"));
        let fields: Vec<&str> = line.split_whitespace().collect();
        let length: usize = fields[1].parse().unwrap();
        decode_all(&hex(fields[3]), &DecodeLimits::new(length)).unwrap()
    }

    /// `fast_frames.txt` holds the length and the XXH64 of the frame for each
    /// input: a change of the encoder's output is noticed here. libzstd decodes
    /// every one of these frames to its input.
    #[test]
    fn fast_frames_keep_their_bytes_and_libzstd_decodes_them() {
        let mut changed = Vec::new();
        let mut seen = 0;
        for line in FAST.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let data = if fields[0] == "range256x40000" {
                (0..=255_u8).cycle().take(256 * 40_000).collect()
            } else {
                corpus_slice(fields[0])
            };
            assert_eq!(data.len(), fields[1].parse::<usize>().unwrap(), "{line}");
            let frame = encode_all(&data, &EncodeParams::new(Level::Fast));
            assert_eq!(
                decode_all(&frame, &DecodeLimits::new(data.len())).as_deref(),
                Ok(&data[..]),
                "{line}"
            );
            let reference = zstd::bulk::decompress(&frame, data.len().max(1));
            assert!(
                reference.is_ok_and(|decoded| decoded == data),
                "libzstd: {line}"
            );
            let (length, digest) = (frame.len(), xxh64(&frame, 0));
            if fields[2..] != [length.to_string(), format!("{digest:016x}")] {
                changed.push(format!(
                    "{} {} {length} {digest:016x}",
                    fields[0], fields[1]
                ));
            }
            seen += 1;
        }
        assert_eq!(seen, 39, "the file must keep all 39 inputs");
        assert!(changed.is_empty(), "other bytes:\n{}", changed.join("\n"));
    }

    /// Text-like data: words drawn from a small vocabulary, so there are
    /// repeats at many distances and a skewed byte distribution.
    fn words(seed: u64, len: usize) -> Vec<u8> {
        const VOCABULARY: [&str; 12] = [
            "region ",
            "task ",
            "cancel ",
            "obligation ",
            "scope ",
            "spawn ",
            "join ",
            "the ",
            "of ",
            "a ",
            "budget\n",
            "trace ",
        ];
        let mut state = seed;
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.extend_from_slice(
                VOCABULARY[usize::try_from(state >> 60).unwrap() % 12].as_bytes(),
            );
        }
        out.truncate(len);
        out
    }

    #[test]
    fn fast_frames_round_trip_and_compress() {
        let seven_bit: Vec<u8> = lcg(77, 20_000)
            .into_iter()
            .map(|byte| byte & 0x7F)
            .collect();
        let mut mixed = words(3, 150_000);
        mixed.extend(lcg(4, 40_000));
        mixed.extend(words(3, 150_000));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("one byte", vec![7]),
            ("text 63", words(1, 63)),
            ("text 64", words(1, 64)),
            ("text 255", words(1, 255)),
            ("text 256", words(1, 256)),
            ("text 16 KiB - 1", words(2, 16 * 1024 - 1)),
            ("text 16 KiB", words(2, 16 * 1024)),
            ("text 128 KiB", words(2, 128 * 1024)),
            ("text 128 KiB + 1", words(2, 128 * 1024 + 1)),
            ("text 1 MiB", words(5, 1 << 20)),
            ("zeros 300000", vec![0; 300_000]),
            ("random 70000", lcg(9, 70_000)),
            // Equal Huffman weights for all 128 symbols (see huffman.rs).
            ("random 7-bit", seven_bit),
            ("text, noise, the same text", mixed),
        ];
        for (name, data) in &cases {
            for checksum in [true, false] {
                let params = EncodeParams {
                    checksum,
                    ..EncodeParams::new(Level::Fast)
                };
                let frame = encode_all(data, &params);
                let limits = DecodeLimits {
                    require_content_size: true,
                    ..DecodeLimits::new(data.len())
                };
                assert_eq!(
                    decode_all(&frame, &limits).as_deref(),
                    Ok(&data[..]),
                    "{name}, checksum {checksum}"
                );
                // Incompressible data costs at most the headers.
                let blocks = data.len().div_ceil(128 * 1024).max(1);
                assert!(frame.len() <= data.len() + 3 * blocks + 18, "{name}");
            }
        }
        let size = |name: &str| {
            let (_, data) = cases.iter().find(|(case, _)| *case == name).unwrap();
            encode_all(data, &EncodeParams::new(Level::Fast)).len()
        };
        assert!(
            size("zeros 300000") < 300,
            "runs collapse to a few sequences"
        );
        assert!(
            size("text 1 MiB") < (1 << 20) / 4,
            "repetitive text compresses"
        );
        assert!(
            size("random 7-bit") < 18_500,
            "7-bit literals use Huffman coding"
        );
        // The second copy of the text matches the first, 190 000 bytes back.
        assert!(size("text, noise, the same text") < size("text 128 KiB") + 70_000);
    }

    #[test]
    fn large_inputs_use_a_bounded_window() {
        let data = lcg(99, (8 << 20) + 1);
        let frame = encode_all(&data, &EncodeParams::new(Level::Store));
        assert_eq!(frame[4] & 0x20, 0, "not single segment");
        assert_eq!(
            decode_all(&frame, &DecodeLimits::new(data.len())).map(|out| out == data),
            Ok(true)
        );
    }
}
