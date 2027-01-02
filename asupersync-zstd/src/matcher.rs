//! The match finder of [`Level::Fast`](crate::Level::Fast): one hash table
//! of recent positions, greedy matching, and a check of the last two
//! offsets, which cost almost nothing to name again.

/// Log2 of the hash table size.
const HASH_LOG: u32 = 16;

/// The shortest match at one of the last two offsets. It names no new
/// distance, so it pays off earlier than a match from the hash table.
const SHORT_REPEAT: usize = 4;

/// How far ahead of the position the last offset is tried, as in libzstd's
/// fast strategy. The text after a match differs from its source in the next
/// byte, so a repeat can only begin later.
const REPEAT_AHEAD: usize = 2;

/// Multiplier of the position hash (the XXH64 prime 1).
const PRIME: u64 = 0x9E37_79B1_85EB_CA87;

/// Content smaller than this hashes and matches at least 5 bytes; larger
/// content uses 6, which finds fewer but longer matches.
const SMALL_CONTENT: usize = 16 * 1024;

/// An empty hash table slot.
const EMPTY: usize = usize::MAX;

/// One match: `literals_length` bytes after the previous match, then
/// `length` bytes that repeat the bytes `offset` back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    /// Unmatched bytes before the match.
    pub literals_length: usize,
    /// Distance back to the source of the match, at least 1.
    pub offset: usize,
    /// Matched bytes, at least 4.
    pub length: usize,
}

/// The length of the common prefix of `a` and `b`, compared eight bytes at a
/// time.
pub fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let word = |bytes: &[u8], at: usize| {
        let mut word = [0_u8; 8];
        word.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(word)
    };
    let mut len = 0;
    while len + 8 <= limit {
        let differ = word(a, len) ^ word(b, len);
        if differ != 0 {
            return len + (differ.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < limit && a[len] == b[len] {
        len += 1;
    }
    len
}

/// The eight bytes at `position` as a little-endian word, when they exist.
fn load(src: &[u8], position: usize) -> Option<u64> {
    let end = position.checked_add(8)?;
    let bytes: [u8; 8] = src.get(position..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// The low `width` (at most 7) bytes of a word.
const fn low_bytes(width: usize) -> u64 {
    (1 << (8 * width)) - 1
}

/// The `width` bytes at `position` as an integer (one load when the input
/// has eight readable bytes there).
fn key(src: &[u8], position: usize, width: usize) -> u64 {
    load(src, position).map_or_else(
        || {
            let mut word = [0_u8; 8];
            word[..width].copy_from_slice(&src[position..position + width]);
            u64::from_le_bytes(word)
        },
        |word| word & low_bytes(width),
    )
}

/// Whether the `width` bytes at `a` and at `b` are equal.
fn same(src: &[u8], a: usize, b: usize, width: usize) -> bool {
    match (load(src, a), load(src, b)) {
        (Some(x), Some(y)) => (x ^ y) & low_bytes(width) == 0,
        _ => src[a..a + width] == src[b..b + width],
    }
}

/// The hash of the `width` bytes at `position`.
fn hash(src: &[u8], position: usize, width: usize) -> usize {
    usize::try_from(key(src, position, width).wrapping_mul(PRIME) >> (u64::BITS - HASH_LOG))
        .unwrap_or(0)
}

/// A greedy match finder for one frame. Its hash table carries over from
/// block to block, so a block finds matches in earlier blocks; entries that
/// fall out of the window are skipped.
pub struct MatchFinder {
    table: Vec<usize>,
    /// Bytes hashed, and the shortest match that the table finds.
    width: usize,
}

impl MatchFinder {
    /// A finder with an empty table, for a frame of `content_len` bytes.
    pub fn new(content_len: usize) -> Self {
        Self {
            table: vec![EMPTY; 1 << HASH_LOG],
            width: if content_len < SMALL_CONTENT { 5 } else { 6 },
        }
    }

    /// Fills `matches` with greedy matches covering `src[start..end]`, the
    /// next block of the frame. A match may reach back to `window_start` but
    /// never before it. The bytes after the last match are the block's
    /// trailing literals.
    pub fn find(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        window_start: usize,
        matches: &mut Vec<Match>,
    ) {
        matches.clear();
        let width = self.width;
        let mut anchor = start;
        let mut ip = start;
        // The offsets of the last match and of the last one that differed. Both
        // come from this block: a match further on reaches less far back than
        // the one that they come from, so it stays inside the window.
        let (mut last_offset, mut older_offset) = (0_usize, 0_usize);
        // Whether `SHORT_REPEAT` bytes at a position repeat those an offset back.
        let repeats = |at: usize, offset: usize| {
            offset > 0 && at + SHORT_REPEAT <= end && same(src, at, at - offset, SHORT_REPEAT)
        };
        while ip + width <= end {
            let slot = hash(src, ip, width);
            let previous = self.table[slot];
            self.table[slot] = ip;
            let ahead = ip + REPEAT_AHEAD;
            // The last offset first, then the hash table.
            let (mut source, compared) = if repeats(ahead, last_offset) {
                ip = ahead;
                (ahead - last_offset, SHORT_REPEAT)
            } else if previous != EMPTY
                && previous >= window_start
                && same(src, previous, ip, width)
            {
                (previous, width)
            } else {
                // Step faster through data that keeps missing: one more byte
                // every 128 since the last match, as libzstd's fast strategy
                // does (kStepIncr). Incompressible input costs a few
                // thousand lookups per block instead of tens of thousands.
                ip += 1 + ((ip - anchor) >> 7);
                continue;
            };
            let mut length =
                compared + common_prefix(&src[source + compared..end], &src[ip + compared..end]);
            while ip > anchor && source > window_start && src[ip - 1] == src[source - 1] {
                ip -= 1;
                source -= 1;
                length += 1;
            }
            let offset = ip - source;
            matches.push(Match {
                literals_length: ip - anchor,
                offset,
                length,
            });
            if offset != last_offset {
                older_offset = last_offset;
                last_offset = offset;
            }
            for position in [ip + 2, ip + length - 2] {
                if position + width <= end {
                    self.table[hash(src, position, width)] = position;
                }
            }
            ip += length;
            // Records whose fields come from two earlier places in turn: the
            // older offset often fits right where the match ended.
            while repeats(ip, older_offset) {
                std::mem::swap(&mut last_offset, &mut older_offset);
                let from = ip - last_offset + SHORT_REPEAT;
                let length =
                    SHORT_REPEAT + common_prefix(&src[from..end], &src[ip + SHORT_REPEAT..end]);
                matches.push(Match {
                    literals_length: 0,
                    offset: last_offset,
                    length,
                });
                if ip + width <= end {
                    self.table[hash(src, ip, width)] = ip;
                }
                ip += length;
            }
            anchor = ip;
        }
    }
}

/// Two independent tables keep a short-prefix collision from evicting a
/// useful long match. Both contain absolute positions in the current frame.
pub struct DoubleFastFinder {
    short: Vec<usize>,
    long: Vec<usize>,
}

impl DoubleFastFinder {
    const SHORT: usize = 5;

    pub(crate) fn new() -> Self {
        Self {
            short: vec![EMPTY; 1 << HASH_LOG],
            long: vec![EMPTY; 1 << HASH_LOG],
        }
    }

    fn long_slot(src: &[u8], pos: usize, end: usize) -> Option<usize> {
        let word = load(&src[..end], pos)?;
        Some((word.wrapping_mul(PRIME) >> (u64::BITS - HASH_LOG)) as usize)
    }

    fn remember(&mut self, src: &[u8], pos: usize, end: usize) {
        if end - pos >= Self::SHORT {
            self.short[hash(src, pos, Self::SHORT)] = pos;
            if let Some(slot) = Self::long_slot(src, pos, end) {
                self.long[slot] = pos;
            }
        }
    }

    pub(crate) fn find(
        &mut self,
        src: &[u8],
        start: usize,
        end: usize,
        window_start: usize,
        matches: &mut Vec<Match>,
    ) {
        matches.clear();
        let mut anchor = start;
        let mut pos = start;
        // Both offsets come from this block, as in `MatchFinder::find`.
        let (mut last_offset, mut older_offset) = (0_usize, 0_usize);
        let repeats = |at: usize, offset: usize| {
            offset > 0 && at + SHORT_REPEAT <= end && same(src, at, at - offset, SHORT_REPEAT)
        };
        while end - pos >= Self::SHORT {
            let long_slot = Self::long_slot(src, pos, end);
            let short_slot = hash(src, pos, Self::SHORT);
            let short = std::mem::replace(&mut self.short[short_slot], pos);
            let long = long_slot.map(|slot| std::mem::replace(&mut self.long[slot], pos));
            // The last offset at the next byte first, as in libzstd's dfast
            // strategy, then the long and the short table.
            let ahead = pos + 1;
            let repeated = repeats(ahead, last_offset);
            let (mut at, compared) = if repeated {
                pos = ahead;
                (ahead - last_offset, SHORT_REPEAT)
            } else {
                let candidate = long
                    .into_iter()
                    .chain([short])
                    .find(|&at| at < pos && at >= window_start && same(src, at, pos, Self::SHORT));
                let Some(at) = candidate else {
                    // Thin out probes only after a sustained run of misses.
                    pos = (pos + 1 + ((pos - anchor) >> 9)).min(end);
                    continue;
                };
                (at, Self::SHORT)
            };
            let mut len =
                compared + common_prefix(&src[at + compared..end], &src[pos + compared..end]);
            // One literal can buy a much longer sequence on the next byte.
            // Only probe after a short match, which bounds repeated scanning.
            if !repeated
                && len < 8
                && let Some(slot) = Self::long_slot(src, pos + 1, end)
            {
                let next = self.long[slot];
                if next <= pos
                    && next >= window_start
                    && src[next..next + 8] == src[pos + 1..pos + 9]
                {
                    pos += 1;
                    at = next;
                    len = 8 + common_prefix(&src[at + 8..end], &src[pos + 8..end]);
                }
            }
            while pos > anchor && at > window_start && src[pos - 1] == src[at - 1] {
                pos -= 1;
                at -= 1;
                len += 1;
            }
            let offset = pos - at;
            matches.push(Match {
                literals_length: pos - anchor,
                offset,
                length: len,
            });
            if offset != last_offset {
                older_offset = last_offset;
                last_offset = offset;
            }
            // Keep both ends of a long sequence searchable without rehashing
            // an entire block of already matched bytes.
            for inside in (pos + 1..pos + len.min(64)).step_by(3) {
                self.remember(src, inside, end);
            }
            self.remember(src, pos + len - 2, end);
            pos += len;
            // The older offset often fits right where the match ended.
            while repeats(pos, older_offset) {
                std::mem::swap(&mut last_offset, &mut older_offset);
                let from = pos - last_offset + SHORT_REPEAT;
                let length =
                    SHORT_REPEAT + common_prefix(&src[from..end], &src[pos + SHORT_REPEAT..end]);
                matches.push(Match {
                    literals_length: 0,
                    offset: last_offset,
                    length,
                });
                self.remember(src, pos, end);
                pos += length;
            }
            anchor = pos;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DoubleFastFinder, Match, MatchFinder, common_prefix, key, same};

    /// The one-load key and comparison equal the byte-wise ones, including
    /// positions too close to the end for an 8-byte load.
    #[test]
    fn word_loads_match_bytewise_keys_and_comparisons() {
        let src: Vec<u8> = (0..64_u8).map(|i| i % 3).collect();
        for width in [5, 6] {
            for a in 0..=src.len() - width {
                let mut word = [0_u8; 8];
                word[..width].copy_from_slice(&src[a..a + width]);
                assert_eq!(key(&src, a, width), u64::from_le_bytes(word), "key at {a}");
                for b in 0..=src.len() - width {
                    assert_eq!(
                        same(&src, a, b, width),
                        src[a..a + width] == src[b..b + width],
                        "width {width} at {a} and {b}"
                    );
                }
            }
        }
    }

    /// The word-at-a-time prefix equals a byte-by-byte scan, wherever the
    /// first difference falls and whatever the lengths.
    #[test]
    fn common_prefix_matches_a_bytewise_scan() {
        let mut state = 11_u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap()
        };
        for case in 0..3_000 {
            let a: Vec<u8> = (0..next() % 50)
                .map(|_| u8::try_from(next() % 4).unwrap())
                .collect();
            let mut b = a.clone();
            b.truncate(next() % (a.len() + 1));
            if !b.is_empty() && next().is_multiple_of(2) {
                let at = next() % b.len();
                b[at] ^= u8::try_from(1 + next() % 255).unwrap();
            }
            for _ in 0..next() % 10 {
                b.push(u8::try_from(next() % 4).unwrap());
            }
            let naive = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
            assert_eq!(common_prefix(&a, &b), naive, "case {case}");
        }
    }

    /// Executes `matches` over `src[start..]` and checks they rebuild it.
    fn replay(src: &[u8], start: usize, end: usize, window_start: usize, matches: &[Match]) {
        let mut pos = start;
        for found in matches {
            pos += found.literals_length;
            assert!(found.length >= 4);
            assert!(found.offset >= 1 && pos - found.offset >= window_start);
            for k in 0..found.length {
                assert_eq!(src[pos + k], src[pos + k - found.offset], "match at {pos}");
            }
            pos += found.length;
        }
        assert!(pos <= end);
    }

    #[test]
    fn matches_rebuild_the_block_and_respect_the_window() {
        let text: Vec<u8> = b"to be or not to be, that is the question; "
            .iter()
            .copied()
            .cycle()
            .take(200_000)
            .collect();
        let mut matches = Vec::new();
        for (start, end, window_start) in
            [(0, 1_000, 0), (0, 131_072, 0), (131_072, 200_000, 150_000)]
        {
            let mut finder = MatchFinder::new(text.len());
            finder.find(&text, start, end, window_start, &mut matches);
            assert_ne!(
                matches,
                Vec::<Match>::new(),
                "a repetitive text has matches"
            );
            replay(&text, start, end, window_start, &matches);
        }
    }

    /// The matches that the fast and the double-fast finder make of `src`, as
    /// one block.
    fn both_finders(src: &[u8]) -> [Vec<(usize, usize, usize)>; 2] {
        let (mut fast, mut double_fast) = (Vec::new(), Vec::new());
        MatchFinder::new(src.len()).find(src, 0, src.len(), 0, &mut fast);
        DoubleFastFinder::new().find(src, 0, src.len(), 0, &mut double_fast);
        [fast, double_fast].map(|matches| {
            replay(src, 0, src.len(), 0, &matches);
            matches
                .iter()
                .map(|found| (found.literals_length, found.offset, found.length))
                .collect()
        })
    }

    /// Two records with another number in the middle: ";wxy" is too short for
    /// the hash tables, and the last offset names it for free.
    #[test]
    fn four_bytes_at_the_last_offset_are_a_match() {
        let expected = [(17, 17, 10), (2, 17, 4)];
        let [fast, double_fast] = both_finders(b"field-one:AA;wxy!field-one:BB;wxy?");
        assert_eq!(fast, expected, "fast");
        assert_eq!(double_fast, expected, "double fast");
    }

    /// "abcdef" comes from 21 bytes back, "234567" from 17, and right behind it
    /// "4567" from 21 bytes back again.
    #[test]
    fn the_offset_before_the_last_one_is_tried_right_after_a_match() {
        let expected = [(21, 21, 6), (0, 17, 6), (0, 21, 4)];
        let [fast, double_fast] = both_finders(b"abcdefgh01234567WXYZ#abcdef2345674567!");
        assert_eq!(fast, expected, "fast");
        assert_eq!(double_fast, expected, "double fast");
    }

    /// Repeats everywhere, and windows that begin anywhere before the block: a
    /// match never reaches behind the window, whichever check found it.
    #[test]
    fn no_match_reaches_behind_any_window() {
        let mut state = 21_u64;
        let mut below = move |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap() % bound
        };
        let mut matches = Vec::new();
        let mut at_the_edge = [0; 2];
        for _ in 0..4_000 {
            let mut src: Vec<u8> = (0..40)
                .map(|_| b'a' + u8::try_from(below(26)).unwrap())
                .collect();
            while src.len() < 300 {
                let from = below(src.len() - 4);
                let length = (4 + below(12)).min(src.len() - from);
                src.extend_from_within(from..from + length);
                if below(2) == 0 {
                    src.push(b'0' + u8::try_from(below(10)).unwrap());
                }
            }
            let mut fast = MatchFinder::new(src.len());
            let mut double_fast = DoubleFastFinder::new();
            let (mut start, mut floor) = (0, 0);
            while start < src.len() {
                let end = (start + 1 + below(150)).min(src.len());
                floor += below(start - floor + 1);
                for (finder, edges) in at_the_edge.iter_mut().enumerate() {
                    if finder == 0 {
                        fast.find(&src, start, end, floor, &mut matches);
                    } else {
                        double_fast.find(&src, start, end, floor, &mut matches);
                    }
                    replay(&src, start, end, floor, &matches);
                    let mut pos = start;
                    for found in &matches {
                        pos += found.literals_length;
                        *edges += usize::from(floor > 0 && pos - found.offset == floor);
                        pos += found.length;
                    }
                }
                start = end;
            }
        }
        assert!(
            at_the_edge.iter().all(|&edges| edges > 100),
            "too few matches at the edge (fast, double fast): {at_the_edge:?}"
        );
    }

    #[test]
    fn double_fast_looks_past_a_short_match_for_a_longer_sequence() {
        let src = b"BCDEFGHIJKL@ABCDE!#ABCDEFGHIJKL";
        let mut matches = Vec::new();
        DoubleFastFinder::new().find(src, 0, src.len(), 0, &mut matches);
        replay(src, 0, src.len(), 0, &matches);
        // "ABCDE" has a recent short hit, but the following "BCDEFGHIJKL"
        // is longer and comes from the start of the frame.
        assert_eq!(matches.last().unwrap().length, 11);
        assert_eq!(matches.last().unwrap().offset, src.len() - 11);
    }

    #[test]
    fn double_fast_respects_window_and_block_boundaries() {
        let src = b"abcde-LONG-prefix!abcde?abcde-LONG-prefix!abcde-LONG-prefix";
        let mut finder = DoubleFastFinder::new();
        let mut matches = Vec::new();
        for (start, end, floor) in [(0, 24, 0), (24, 42, 0), (42, src.len(), 30)] {
            finder.find(src, start, end, floor, &mut matches);
            replay(src, start, end, floor, &matches);
            if start == 24 {
                assert_eq!(matches[0].length, end - start);
                assert_eq!(matches[0].offset, 24);
            }
        }
    }

    /// The table carries over: the second block, a copy of the first, is
    /// one match back into the first block.
    #[test]
    fn later_blocks_match_into_earlier_ones() {
        let mut state = 5_u64;
        let mut data: Vec<u8> = (0..40_000)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_be_bytes()[0]
            })
            .collect();
        data.extend_from_within(..);
        let mut finder = MatchFinder::new(data.len());
        let mut matches = Vec::new();
        finder.find(&data, 0, 40_000, 0, &mut matches);
        assert_eq!(matches, Vec::<Match>::new(), "random bytes repeat nothing");
        finder.find(&data, 40_000, 80_000, 0, &mut matches);
        assert_eq!(
            matches,
            [Match {
                literals_length: 0,
                offset: 40_000,
                length: 40_000
            }]
        );
    }

    #[test]
    fn a_repeated_block_is_one_long_match() {
        let mut data: Vec<u8> = (0..=255_u8).collect();
        data.extend_from_within(..);
        let mut finder = MatchFinder::new(data.len());
        let mut matches = Vec::new();
        finder.find(&data, 0, data.len(), 0, &mut matches);
        assert_eq!(
            matches,
            [Match {
                literals_length: 256,
                offset: 256,
                length: 256
            }]
        );
    }

    #[test]
    fn unrelated_bytes_have_no_matches() {
        let mut state = 1_u64;
        let data: Vec<u8> = (0..5_000)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_be_bytes()[0]
            })
            .collect();
        let mut finder = MatchFinder::new(data.len());
        let mut matches = Vec::new();
        finder.find(&data, 0, data.len(), 0, &mut matches);
        assert_eq!(matches, Vec::<Match>::new(), "random bytes repeat nothing");
    }
}
