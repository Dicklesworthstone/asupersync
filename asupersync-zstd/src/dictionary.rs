//! Out-of-band dictionaries as specified in RFC 8878 §5.

use crate::DecodeError;
use crate::fse::DecodeTable;
use crate::huffman::{HuffmanTable, read_tree_description};
use crate::sequences::SequenceState;
use std::sync::Arc;

const MAGIC: [u8; 4] = 0xec30_a437_u32.to_le_bytes();

fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, DecodeError> {
    let field = bytes.get(*pos..*pos + 4).ok_or(DecodeError::Truncated)?;
    let value = u32::from_le_bytes(field.try_into().map_err(|_| DecodeError::Truncated)?);
    *pos += 4;
    Ok(value)
}

/// A reusable, immutable raw-content or formatted Zstandard dictionary.
/// Clones share the prepared tables and content.
#[derive(Clone)]
pub struct Dictionary(Arc<DictionaryData>);

struct DictionaryData {
    id: u32,
    content: Box<[u8]>,
    initial: Option<(HuffmanTable, [DecodeTable; 3], [usize; 3])>,
}

impl std::fmt::Debug for Dictionary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dictionary")
            .field("id", &self.id())
            .field("content_bytes", &self.content().len())
            .finish_non_exhaustive()
    }
}

impl Dictionary {
    /// Prepare a dictionary, refusing input larger than the caller's byte limit.
    /// The standard dictionary magic selects the trained format; other bytes
    /// are interpreted as raw history.
    pub fn parse(bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::Malformed("dictionary exceeds byte limit"));
        }
        if !bytes.starts_with(&MAGIC) {
            return Self::from_raw_content(bytes, max_bytes);
        }
        let mut pos = MAGIC.len();
        let id = take_u32(bytes, &mut pos)?;
        if id == 0 {
            return Err(DecodeError::Malformed("zero formatted dictionary ID"));
        }
        let (huffman, used) = read_tree_description(&bytes[pos..])
            .map_err(|_| DecodeError::Malformed("dictionary Huffman tree"))?;
        pos += used;
        let tables = SequenceState::dictionary_tables(bytes, &mut pos)?;
        let mut offsets = [0; 3];
        for offset in &mut offsets {
            *offset = usize::try_from(take_u32(bytes, &mut pos)?)
                .map_err(|_| DecodeError::Malformed("dictionary repeat offset"))?;
        }
        let content = &bytes[pos..];
        if offsets.iter().any(|&o| o == 0 || o > content.len()) {
            return Err(DecodeError::Malformed(
                "dictionary repeat offset outside content",
            ));
        }
        Ok(Self(Arc::new(DictionaryData {
            id,
            content: content.into(),
            initial: Some((huffman, tables, offsets)),
        })))
    }

    /// Use the bytes literally as initial history, even if they start with dictionary magic.
    pub fn from_raw_content(bytes: &[u8], max_bytes: usize) -> Result<Self, DecodeError> {
        if bytes.len() > max_bytes {
            return Err(DecodeError::Malformed("dictionary exceeds byte limit"));
        }
        if bytes.len() < 8 {
            return Err(DecodeError::Malformed(
                "raw dictionary shorter than eight bytes",
            ));
        }
        Ok(Self(Arc::new(DictionaryData {
            id: 0,
            content: bytes.into(),
            initial: None,
        })))
    }

    /// Frame dictionary ID, or zero for raw content.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.0.id
    }

    /// Append decoded frames using this dictionary as each frame's initial
    /// history. Limits apply to the appended bytes. On error, earlier contents
    /// of `out` are preserved.
    pub fn decode_append(
        &self,
        input: &[u8],
        out: &mut Vec<u8>,
        limits: &crate::DecodeLimits,
    ) -> Result<usize, DecodeError> {
        crate::frame::decode_append_with_history(input, out, limits, Some(self))
    }

    pub(crate) fn content(&self) -> &[u8] {
        &self.0.content
    }
    pub(crate) fn initial(&self) -> Option<&(HuffmanTable, [DecodeTable; 3], [usize; 3])> {
        self.0.initial.as_ref()
    }
    pub(crate) fn check_id(dictionary: Option<&Self>, id: u64) -> Result<(), DecodeError> {
        if id == 0 {
            return Ok(());
        }
        match dictionary {
            None => Err(DecodeError::DictionaryUnsupported),
            Some(d) if u64::from(d.id()) == id => Ok(()),
            Some(_) => Err(DecodeError::Malformed("frame dictionary ID mismatch")),
        }
    }
}
