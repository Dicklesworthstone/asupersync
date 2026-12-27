//! A reusable match index for compressing independent records with a shared dictionary.

use crate::dictionary::Dictionary;
use crate::encode::{EncodeParams, encode_with_limit};
use crate::matcher::{Match, common_prefix};

/// Prepared encoder for many independent frames that share one dictionary.
///
/// Building the index scans the dictionary once. Each frame starts with the
/// same dictionary state, so frames may be stored or transmitted independently.
pub struct DictionaryEncoder {
    dictionary: Dictionary,
    positions: Vec<usize>,
}

impl DictionaryEncoder {
    const PREFIX: usize = 5;

    /// Prepare at most 65,536 match positions for the supplied dictionary.
    #[must_use]
    pub fn new(dictionary: Dictionary) -> Self {
        let content = dictionary.content();
        let slots = content.len().clamp(1, 1 << 16).next_power_of_two();
        let mut positions = vec![usize::MAX; slots];
        for (i, prefix) in content.windows(Self::PREFIX).enumerate() {
            positions[Self::slot(prefix, slots)] = i;
        }
        Self {
            dictionary,
            positions,
        }
    }

    /// Encode one frame. The dictionary's ID, when present, is written into the header.
    #[must_use]
    pub fn encode_all(&self, input: &[u8], params: &EncodeParams) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(input, params, &mut out);
        out
    }

    /// Encode one dictionary frame within the decoder's negotiated window.
    /// Returns `None` when a window below 1 KiB cannot represent the input.
    #[must_use]
    pub fn encode_all_with_window(
        &self,
        input: &[u8],
        params: &EncodeParams,
        max_window_log: u8,
    ) -> Option<Vec<u8>> {
        crate::encode::encode_with_window(input, *params, max_window_log, Some(self))
    }

    /// Append one complete dictionary frame to the destination.
    pub fn encode_into(&self, input: &[u8], params: &EncodeParams, out: &mut Vec<u8>) {
        encode_with_limit(input, *params, u8::MAX, Some(self), out);
    }

    pub(crate) fn dictionary(&self) -> &Dictionary {
        &self.dictionary
    }

    fn slot(prefix: &[u8], slots: usize) -> usize {
        let mut word = [0; 8];
        word[..Self::PREFIX].copy_from_slice(&prefix[..Self::PREFIX]);
        let hash = u64::from_le_bytes(word).wrapping_mul(0x9e37_79b1_85eb_ca87);
        ((hash >> 32) as usize) & (slots - 1)
    }

    fn candidate(&self, src: &[u8], at: usize, end: usize) -> Option<(usize, usize)> {
        let target = &src[at..end];
        let prefix = target.get(..Self::PREFIX)?;
        let index = self.positions[Self::slot(prefix, self.positions.len())];
        let content = self.dictionary.content();
        let source = content.get(index..)?;
        if !source.starts_with(prefix) {
            return None;
        }
        let offset = at.checked_add(content.len() - index)?;
        u32::try_from(offset.checked_add(3)?).ok()?;
        Some((
            offset,
            Self::PREFIX + common_prefix(&target[Self::PREFIX..], &source[Self::PREFIX..]),
        ))
    }

    // Merge dictionary matches into the local strategy's parse. A dictionary
    // match can span a local match; any usable suffix of the local match still
    // names the same backward distance.
    pub(crate) fn add_matches(
        &self,
        src: &[u8],
        start: usize,
        end: usize,
        window: usize,
        local: &[Match],
        out: &mut Vec<Match>,
    ) {
        out.clear();
        let mut original = local.iter();
        let mut next = original.next();
        let mut original_end = start;
        let mut anchor = start;
        let mut pos = start;
        while pos < end {
            let mut local_match = None;
            while let Some(m) = next {
                let match_start = original_end + m.literals_length;
                let match_end = match_start + m.length;
                if pos < match_start {
                    break;
                }
                if pos < match_end && match_end - pos >= 3 {
                    local_match = Some((m.offset, match_end - pos));
                    break;
                }
                original_end = match_end;
                next = original.next();
            }
            let external = if pos <= window {
                self.candidate(src, pos, end)
            } else {
                None
            };
            let chosen = match (local_match, external) {
                (Some(local), Some(dict)) if local.1 >= dict.1 => Some(local),
                (_, Some(dict)) => Some(dict),
                (local, None) => local,
            };
            if let Some((offset, length)) = chosen {
                out.push(Match {
                    offset,
                    length,
                    literals_length: pos - anchor,
                });
                pos += length;
                anchor = pos;
            } else {
                pos += 1;
            }
        }
    }
}
