//! The sequences section of a compressed block and its execution,
//! RFC 8878 §3.1.1.3.2 and §3.1.1.4-3.1.1.5.

use std::borrow::Cow;

use crate::bitio::{BackwardBitReader, BitWriter};
use crate::frame::DecodeError;
use crate::fse::{
    DecodeTable, EncodeTable, LITERALS_LENGTH_DEFAULT, LITERALS_LENGTH_DEFAULT_LOG,
    MATCH_LENGTH_DEFAULT, MATCH_LENGTH_DEFAULT_LOG, OFFSET_DEFAULT, OFFSET_DEFAULT_LOG, normalize,
    read_table_description, write_table_description,
};

/// The largest output one block may produce (Block_Maximum_Size).
pub const MAX_BLOCK_OUTPUT: usize = 128 * 1024;

/// (baseline, extra bits) per literals-length code, RFC 8878 Table 16.
const LITERALS_LENGTH_CODES: [(u32, u8); 36] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
];

/// (baseline, extra bits) per match-length code, RFC 8878 Table 17.
const MATCH_LENGTH_CODES: [(u32, u8); 53] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 0),
    (17, 0),
    (18, 0),
    (19, 0),
    (20, 0),
    (21, 0),
    (22, 0),
    (23, 0),
    (24, 0),
    (25, 0),
    (26, 0),
    (27, 0),
    (28, 0),
    (29, 0),
    (30, 0),
    (31, 0),
    (32, 0),
    (33, 0),
    (34, 0),
    (35, 1),
    (37, 1),
    (39, 1),
    (41, 1),
    (43, 2),
    (47, 2),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 5),
    (131, 7),
    (259, 8),
    (515, 9),
    (1027, 10),
    (2051, 11),
    (4099, 12),
    (8195, 13),
    (16387, 14),
    (32771, 15),
    (65539, 16),
];

/// The largest offset code: 31 extra bits reach any window this decoder
/// accepts.
const MAX_OFFSET_CODE: u8 = 31;

/// Per-frame sequence decoding state: the previous block's tables (for
/// Repeat mode), the predefined tables, and the repeat-offset history.
pub struct SequenceState {
    pub(crate) dictionary: Option<crate::Dictionary>,
    previous: [Option<DecodeTable>; 3],
    predefined: [DecodeTable; 3],
    repeat_offsets: [usize; 3],
}

const LITERALS_LENGTH: usize = 0;
const OFFSET: usize = 1;
const MATCH_LENGTH: usize = 2;

impl SequenceState {
    /// The state at the start of a frame (repeat offsets 1, 4, 8).
    pub fn new() -> Result<Self, DecodeError> {
        let predefined = |counts: &[i16], log| {
            DecodeTable::new(counts, log).map_err(|_| DecodeError::Malformed("predefined table"))
        };
        Ok(Self {
            dictionary: None,
            previous: [None, None, None],
            predefined: [
                predefined(&LITERALS_LENGTH_DEFAULT, LITERALS_LENGTH_DEFAULT_LOG)?,
                predefined(&OFFSET_DEFAULT, OFFSET_DEFAULT_LOG)?,
                predefined(&MATCH_LENGTH_DEFAULT, MATCH_LENGTH_DEFAULT_LOG)?,
            ],
            repeat_offsets: [1, 4, 8],
        })
    }

    pub(crate) fn dictionary_tables(
        input: &[u8],
        pos: &mut usize,
    ) -> Result<[DecodeTable; 3], DecodeError> {
        let mut state = Self::new()?;
        let offset = state.table(OFFSET, 2, input, pos)?;
        let ml = state.table(MATCH_LENGTH, 2, input, pos)?;
        let ll = state.table(LITERALS_LENGTH, 2, input, pos)?;
        Ok([ll, offset, ml])
    }

    pub(crate) fn start_frame(
        dictionary: Option<&crate::Dictionary>,
    ) -> Result<(Self, Option<crate::huffman::HuffmanTable>), DecodeError> {
        let mut state = Self::new()?;
        state.dictionary = dictionary.cloned();
        let huffman =
            dictionary
                .and_then(crate::Dictionary::initial)
                .map(|(h, tables, offsets)| {
                    state.previous = tables.clone().map(Some);
                    state.repeat_offsets = *offsets;
                    h.clone()
                });
        Ok((state, huffman))
    }

    /// Selects the table of one symbol type from its compression mode,
    /// reading any description from `section` at `pos`.
    fn table(
        &mut self,
        kind: usize,
        mode: u8,
        section: &[u8],
        pos: &mut usize,
    ) -> Result<DecodeTable, DecodeError> {
        let (max_log, max_symbols) = match kind {
            LITERALS_LENGTH => (9, LITERALS_LENGTH_CODES.len()),
            OFFSET => (8, usize::from(MAX_OFFSET_CODE) + 1),
            _ => (9, MATCH_LENGTH_CODES.len()),
        };
        let table = match mode {
            0 => self.predefined[kind].clone(),
            1 => {
                let symbol = *section.get(*pos).ok_or(DecodeError::Truncated)?;
                if usize::from(symbol) >= max_symbols {
                    return Err(DecodeError::Malformed("RLE sequence symbol out of range"));
                }
                *pos += 1;
                DecodeTable::rle(symbol)
            }
            2 => {
                let rest = section.get(*pos..).ok_or(DecodeError::Truncated)?;
                let (log, counts, used) = read_table_description(rest, max_log, max_symbols)
                    .map_err(|_| DecodeError::Malformed("sequence FSE table description"))?;
                *pos += used;
                DecodeTable::new(&counts, log)
                    .map_err(|_| DecodeError::Malformed("sequence FSE distribution"))?
            }
            _ => self.previous[kind].clone().ok_or(DecodeError::Malformed(
                "Repeat mode without a previous table",
            ))?,
        };
        self.previous[kind] = Some(table.clone());
        Ok(table)
    }

    /// Resolves an offset value against the repeat-offset history and
    /// updates the history (RFC 8878 §3.1.1.5).
    fn resolve_offset(
        &mut self,
        offset_value: u64,
        literals_length: u64,
    ) -> Result<usize, DecodeError> {
        let rep = &mut self.repeat_offsets;
        if offset_value > 3 {
            let offset =
                usize::try_from(offset_value - 3).map_err(|_| DecodeError::Malformed("offset"))?;
            *rep = [offset, rep[0], rep[1]];
            return Ok(offset);
        }
        let index = usize::try_from(offset_value).map_err(|_| DecodeError::Malformed("offset"))?
            - 1
            + usize::from(literals_length == 0);
        if index == 0 {
            return Ok(rep[0]);
        }
        let offset = if index == 3 {
            rep[0].saturating_sub(1)
        } else {
            rep[index]
        };
        if offset == 0 {
            return Err(DecodeError::Malformed("zero offset"));
        }
        *rep = if index == 1 {
            [offset, rep[0], rep[2]]
        } else {
            [offset, rep[0], rep[1]]
        };
        Ok(offset)
    }
}

/// Refuses to let `out` grow past `limit` by `extra` more bytes. Only checks:
/// capacity is the caller's (see [`reserve`]), because a streaming decoder
/// passes a limit per block on a long-lived buffer.
fn room(out: &[u8], extra: usize, limit: usize) -> Result<(), DecodeError> {
    match out.len().checked_add(extra) {
        Some(total) if total <= limit => Ok(()),
        _ => Err(DecodeError::OutputTooLarge),
    }
}

/// Makes room for `extra` more bytes in `out`, refusing to grow it past
/// `limit`. Capacity grows geometrically but never beyond `limit`, so a
/// one-shot decode allocates at most its output limit.
pub fn reserve(out: &mut Vec<u8>, extra: usize, limit: usize) -> Result<(), DecodeError> {
    let needed = out
        .len()
        .checked_add(extra)
        .filter(|&needed| needed <= limit)
        .ok_or(DecodeError::OutputTooLarge)?;
    if needed > out.capacity() {
        let target = needed.max(out.capacity().saturating_mul(2)).min(limit);
        out.try_reserve_exact(target - out.len())
            .map_err(|_| DecodeError::OutputTooLarge)?;
    }
    Ok(())
}

/// Appends `length` bytes copied from `offset` bytes back, where source and
/// destination may overlap (offset < length repeats a pattern). The copied
/// span doubles each round, so a long match with a short offset takes a
/// logarithmic number of copies.
fn copy_match(out: &mut Vec<u8>, offset: usize, length: usize) {
    // `out[source..]` repeats with period `offset`, and every chunk but the
    // last is a multiple of `offset`, so appending `out[source..]` again
    // continues the pattern.
    let source = out.len() - offset;
    let mut remaining = length;
    while remaining > 0 {
        let chunk = remaining.min(out.len() - source);
        out.extend_from_within(source..source + chunk);
        remaining -= chunk;
    }
}

/// Bounds on one block's output.
#[derive(Clone, Copy, Debug)]
pub struct BlockBounds {
    /// Where the frame's output starts in `out`: matches never reach before
    /// it.
    pub frame_start: usize,
    /// The frame's window: the farthest a match may reach back.
    pub window: usize,
    /// Block_Maximum_Size, min(window, 128 KiB): the most bytes one block
    /// may produce (RFC 8878 §3.1.1.2.4).
    pub block_maximum: usize,
    /// The length `out` may not pass. decode_sequences only checks it; the
    /// caller makes the capacity.
    pub limit: usize,
}

/// Decodes the sequences section `section` and executes it against
/// `literals`, appending the block's output to `out` within `bounds`. The
/// block's output never grows past `bounds.block_maximum`, not even briefly.
pub fn decode_sequences(
    section: &[u8],
    literals: &[u8],
    state: &mut SequenceState,
    out: &mut Vec<u8>,
    bounds: BlockBounds,
) -> Result<(), DecodeError> {
    let BlockBounds {
        frame_start,
        window,
        block_maximum,
        limit,
    } = bounds;
    let block_start = out.len();
    let first = *section.first().ok_or(DecodeError::Truncated)?;
    let (count, mut pos) = match first {
        0 => (0_usize, 1),
        1..=127 => (usize::from(first), 1),
        128..=254 => {
            let second = *section.get(1).ok_or(DecodeError::Truncated)?;
            ((usize::from(first - 128) << 8) + usize::from(second), 2)
        }
        255 => {
            let low = *section.get(1).ok_or(DecodeError::Truncated)?;
            let high = *section.get(2).ok_or(DecodeError::Truncated)?;
            (usize::from(u16::from_le_bytes([low, high])) + 0x7F00, 3)
        }
    };
    if count == 0 {
        if pos != section.len() {
            return Err(DecodeError::Malformed(
                "bytes after an empty sequences section",
            ));
        }
        if literals.len() > block_maximum {
            return Err(DecodeError::Malformed(
                "block output exceeds Block_Maximum_Size",
            ));
        }
        room(out, literals.len(), limit)?;
        out.extend_from_slice(literals);
        return Ok(());
    }
    let modes = *section.get(pos).ok_or(DecodeError::Truncated)?;
    pos += 1;
    if modes & 3 != 0 {
        return Err(DecodeError::Malformed("reserved sequence mode bits"));
    }
    let literals_length_table = state.table(LITERALS_LENGTH, modes >> 6, section, &mut pos)?;
    let offset_table = state.table(OFFSET, (modes >> 4) & 3, section, &mut pos)?;
    let match_length_table = state.table(MATCH_LENGTH, (modes >> 2) & 3, section, &mut pos)?;
    let stream = section.get(pos..).ok_or(DecodeError::Truncated)?;
    let mut reader = BackwardBitReader::new(stream)
        .map_err(|_| DecodeError::Malformed("sequence bitstream end mark"))?;
    let mut literals_length_state = literals_length_table.initial_state(&mut reader);
    let mut offset_state = offset_table.initial_state(&mut reader);
    let mut match_length_state = match_length_table.initial_state(&mut reader);
    let mut literal_pos = 0_usize;
    for index in 0..count {
        let offset_code = offset_table.cell(offset_state).symbol;
        let match_code = usize::from(match_length_table.cell(match_length_state).symbol);
        let literal_code = usize::from(literals_length_table.cell(literals_length_state).symbol);
        if offset_code > MAX_OFFSET_CODE {
            return Err(DecodeError::Malformed("offset code out of range"));
        }
        let &(match_base, match_bits) = MATCH_LENGTH_CODES
            .get(match_code)
            .ok_or(DecodeError::Malformed("match length code out of range"))?;
        let &(literal_base, literal_bits) = LITERALS_LENGTH_CODES
            .get(literal_code)
            .ok_or(DecodeError::Malformed("literals length code out of range"))?;
        // Extra bits are read offset, match length, literals length.
        let offset_value = (1_u64 << offset_code) + reader.read_bits(u32::from(offset_code));
        let match_length = u64::from(match_base) + reader.read_bits(u32::from(match_bits));
        let literals_length = u64::from(literal_base) + reader.read_bits(u32::from(literal_bits));
        let offset = state.resolve_offset(offset_value, literals_length)?;

        let literals_length = usize::try_from(literals_length)
            .map_err(|_| DecodeError::Malformed("literals length"))?;
        let literal_end = literal_pos
            .checked_add(literals_length)
            .filter(|&end| end <= literals.len())
            .ok_or(DecodeError::Malformed("sequence reads past the literals"))?;
        if out.len() - block_start + literals_length > block_maximum {
            return Err(DecodeError::Malformed(
                "block output exceeds Block_Maximum_Size",
            ));
        }
        room(out, literals_length, limit)?;
        out.extend_from_slice(&literals[literal_pos..literal_end]);
        literal_pos = literal_end;

        let match_length =
            usize::try_from(match_length).map_err(|_| DecodeError::Malformed("match length"))?;
        let history = out.len() - frame_start;
        let dict_back = offset.saturating_sub(history);
        let dictionary_part = if dict_back > 0 && history <= window {
            state.dictionary.as_ref().and_then(|d| {
                d.content()
                    .len()
                    .checked_sub(dict_back)
                    .map(|start| &d.content()[start..start + dict_back.min(match_length)])
            })
        } else {
            None
        };
        if offset == 0 || ((offset > history || offset > window) && dictionary_part.is_none()) {
            return Err(DecodeError::Malformed(
                "offset beyond the available history",
            ));
        }
        if out.len() - block_start + match_length > block_maximum {
            return Err(DecodeError::Malformed(
                "block output exceeds Block_Maximum_Size",
            ));
        }
        room(out, match_length, limit)?;
        let from_dict = dictionary_part.unwrap_or_default();
        out.extend_from_slice(from_dict);
        if match_length > from_dict.len() {
            copy_match(out, offset, match_length - from_dict.len());
        }

        if index + 1 < count {
            // States update literals length, match length, then offset.
            literals_length_state =
                literals_length_table.next_state(literals_length_state, &mut reader);
            match_length_state = match_length_table.next_state(match_length_state, &mut reader);
            offset_state = offset_table.next_state(offset_state, &mut reader);
        }
    }
    if !reader.is_exhausted() {
        return Err(DecodeError::Malformed(
            "sequence bitstream not exactly consumed",
        ));
    }
    let rest = literals.get(literal_pos..).unwrap_or(&[]);
    if out.len() - block_start + rest.len() > block_maximum {
        return Err(DecodeError::Malformed(
            "block output exceeds Block_Maximum_Size",
        ));
    }
    room(out, rest.len(), limit)?;
    out.extend_from_slice(rest);
    Ok(())
}

/// One sequence as the encoder writes it: `literals_length` literals, then a
/// match of `match_length` bytes. `offset_value` is the RFC 8878 offset value
/// (1-3 name a repeat offset, a new offset `d` is `d + 3`; see
/// [`offset_value`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedSequence {
    /// Literals copied before the match.
    pub literals_length: u32,
    /// The offset value, at least 1.
    pub offset_value: u32,
    /// Bytes the match copies, at least 3.
    pub match_length: u32,
}

/// The offset value that makes the decoder resolve `offset`, given the
/// repeat-offset history `rep`, and the history after the sequence: the
/// inverse of the decoder's repeat-offset rules (RFC 8878 §3.1.1.5).
pub fn offset_value(offset: usize, literals_length: usize, rep: [usize; 3]) -> (usize, [usize; 3]) {
    let candidates = if literals_length > 0 {
        rep
    } else {
        [rep[1], rep[2], rep[0].saturating_sub(1)]
    };
    for (index, &candidate) in candidates.iter().enumerate() {
        if candidate == offset && candidate > 0 {
            let slot = index + usize::from(literals_length == 0);
            let next = match slot {
                0 => rep,
                1 => [offset, rep[0], rep[2]],
                _ => [offset, rep[0], rep[1]],
            };
            return (index + 1, next);
        }
    }
    (offset + 3, [offset, rep[0], rep[1]])
}

/// Writes `value` minus the baseline of `code` in the code's extra bits.
fn add_extra_bits(writer: &mut BitWriter, codes: &[(u32, u8)], code: u8, value: u32) -> Option<()> {
    let &(baseline, bits) = codes.get(usize::from(code))?;
    writer.add(u64::from(value.checked_sub(baseline)?), u32::from(bits));
    Some(())
}

/// The code whose baseline is the largest one not above `value`.
#[cfg(test)]
fn code_for(codes: &[(u32, u8)], value: u32) -> u8 {
    let index = codes
        .partition_point(|&(baseline, _)| baseline <= value)
        .saturating_sub(1);
    u8::try_from(index).unwrap_or(u8::MAX)
}

/// `code_for(codes, offset + i)` for every `i` below `N`, at compile time.
/// The index and value counters advance together, so nothing is cast.
const fn small_codes<const N: usize>(codes: &[(u32, u8)], offset: u32) -> [u8; N] {
    let mut table = [0_u8; N];
    let (mut index, mut value) = (0_usize, offset);
    while index < N {
        let (mut at, mut code) = (0_usize, 0_u8);
        while at + 1 < codes.len() && codes[at + 1].0 <= value {
            at += 1;
            code += 1;
        }
        table[index] = code;
        index += 1;
        value += 1;
    }
    table
}

/// The last literals length code.
const LAST_LITERALS_LENGTH_CODE: u32 = 35;

/// The last match length code.
const LAST_MATCH_LENGTH_CODE: u32 = 52;

/// The literals length code of `value` without a search (RFC 8878
/// §3.1.1.3.2.1.1): a table below 64; from 64 on, each code covers one
/// power of two, so the code is the bit width plus a constant, as in
/// libzstd's ZSTD_LLcode.
fn literals_length_code(value: u32) -> u8 {
    const SMALL: [u8; 64] = small_codes(&LITERALS_LENGTH_CODES, 0);
    match usize::try_from(value)
        .ok()
        .and_then(|index| SMALL.get(index))
    {
        Some(&code) => code,
        None => u8::try_from((value.ilog2() + 19).min(LAST_LITERALS_LENGTH_CODE)).unwrap_or(0),
    }
}

/// The match length code of `value` (at least 3) without a search: a table
/// for the first 128 lengths; above, one code per power of two, as in
/// libzstd's ZSTD_MLcode.
fn match_length_code(value: u32) -> u8 {
    const SMALL: [u8; 128] = small_codes(&MATCH_LENGTH_CODES, 3);
    let base = value.saturating_sub(3);
    match usize::try_from(base)
        .ok()
        .and_then(|index| SMALL.get(index))
    {
        Some(&code) => code,
        None => u8::try_from((base.ilog2() + 36).min(LAST_MATCH_LENGTH_CODE)).unwrap_or(0),
    }
}

/// The coding limits of one symbol type.
struct SymbolKind {
    alphabet: usize,
    max_log: u8,
    predefined: &'static [i16],
    predefined_log: u8,
}

const LITERALS_LENGTH_KIND: SymbolKind = SymbolKind {
    alphabet: LITERALS_LENGTH_CODES.len(),
    max_log: 9,
    predefined: &LITERALS_LENGTH_DEFAULT,
    predefined_log: LITERALS_LENGTH_DEFAULT_LOG,
};

const OFFSET_KIND: SymbolKind = SymbolKind {
    // Offset codes 0..=MAX_OFFSET_CODE.
    alphabet: 32,
    max_log: 8,
    predefined: &OFFSET_DEFAULT,
    predefined_log: OFFSET_DEFAULT_LOG,
};

const MATCH_LENGTH_KIND: SymbolKind = SymbolKind {
    alphabet: MATCH_LENGTH_CODES.len(),
    max_log: 9,
    predefined: &MATCH_LENGTH_DEFAULT,
    predefined_log: MATCH_LENGTH_DEFAULT_LOG,
};

/// How one symbol type is coded in a block.
#[derive(Clone)]
enum SymbolTable {
    /// RLE mode: one symbol, no state and no bits.
    Rle(u8),
    /// Predefined or FSE_Compressed mode.
    Fse {
        table: EncodeTable,
        norm: Cow<'static, [i16]>,
        log: u8,
    },
}

impl SymbolTable {
    fn initial_state(&self, symbol: u8) -> usize {
        match self {
            Self::Rle(_) => 0,
            Self::Fse { table, .. } => table.initial_state(symbol),
        }
    }

    fn encode(&self, state: usize, symbol: u8, writer: &mut BitWriter) -> usize {
        match self {
            Self::Rle(_) => 0,
            Self::Fse { table, .. } => table.encode(state, symbol, writer),
        }
    }

    fn flush(&self, state: usize, writer: &mut BitWriter) {
        if let Self::Fse { table, .. } = self {
            table.flush(state, writer);
        }
    }
}

/// Table changes become visible only when their block is committed.
#[derive(Default)]
pub struct EncoderTables([Option<SymbolTable>; 3]);

impl EncoderTables {
    pub(crate) fn apply(&mut self, updates: Self) {
        for (slot, change) in self.0.iter_mut().zip(updates.0) {
            if change.is_some() {
                *slot = change;
            }
        }
    }
}

/// Estimated cost in 1/256 bits. With frame history, interpolate log2 between
/// powers of two so similarly shaped tables can be distinguished. The initial
/// table retains the established whole-bit choice used by the Fast encoder.
fn table_cost(counts: &[u32], norm: &[i16], log: u8, fractional: bool) -> Option<i64> {
    let mut total = 0;
    for (symbol, &n) in counts.iter().enumerate().filter(|&(_, &n)| n != 0) {
        let cells = u32::from(norm.get(symbol)?.unsigned_abs());
        let floor = cells.checked_ilog2()?;
        let fraction = if fractional {
            ((cells << 8) >> floor) - 256
        } else {
            0
        };
        let bits = 256 * (u32::from(log) - floor) - fraction;
        total += i64::from(n) * i64::from(bits);
    }
    Some(total)
}

/// The accuracy log for a table of `distinct` symbols coding `count` codes.
fn pick_log(distinct: usize, count: usize, max_log: u8) -> u8 {
    let bits = u8::try_from(count.max(1).bit_width()).unwrap_or(u8::MAX);
    let mut log = bits.saturating_add(1).min(max_log).max(5);
    while (1_usize << log) < distinct && log < max_log {
        log += 1;
    }
    log
}

/// Chooses the compression mode for one symbol type: RLE for a single
/// symbol, otherwise the cheapest compatible previous, predefined or newly
/// described table (description included). Integer arithmetic keeps the choice
/// deterministic. Returns the mode,
/// the table description to write, and the table.
fn choose_table<'a>(
    kind: &SymbolKind,
    codes: &[u8],
    previous: Option<&'a SymbolTable>,
) -> Option<(u8, Vec<u8>, Cow<'a, SymbolTable>)> {
    let &first = codes.first()?;
    if codes.iter().all(|&code| code == first) {
        if let Some(table @ SymbolTable::Rle(symbol)) = previous
            && *symbol == first
        {
            return Some((3, Vec::new(), Cow::Borrowed(table)));
        }
        return Some((1, vec![first], Cow::Owned(SymbolTable::Rle(first))));
    }
    let mut counts = vec![0_u32; kind.alphabet];
    for &code in codes {
        *counts.get_mut(usize::from(code))? += 1;
    }
    let distinct = counts.iter().filter(|&&n| n != 0).count();
    let log = pick_log(distinct, codes.len(), kind.max_log);
    let norm = normalize(&counts, log)?;
    let description = write_table_description(&norm, log);
    let fractional = previous.is_some();
    let described_cost = (8 * 256) * i64::try_from(description.len()).ok()?
        + table_cost(&counts, &norm, log, fractional)?;
    let predefined_cost = table_cost(&counts, kind.predefined, kind.predefined_log, fractional);
    let best_cost = described_cost.min(predefined_cost.unwrap_or(i64::MAX));
    if let Some(table @ SymbolTable::Fse { norm, log, .. }) = previous
        && table_cost(&counts, norm, *log, fractional).is_some_and(|cost| cost <= best_cost)
    {
        return Some((3, Vec::new(), Cow::Borrowed(table)));
    }
    let (mode, description, norm, log) = if predefined_cost == Some(best_cost) {
        (
            0,
            Vec::new(),
            Cow::Borrowed(kind.predefined),
            kind.predefined_log,
        )
    } else {
        (2, description, Cow::Owned(norm), log)
    };
    let table = EncodeTable::new(&norm, log);
    Some((
        mode,
        description,
        Cow::Owned(SymbolTable::Fse { table, norm, log }),
    ))
}

/// Appends the sequences section (RFC 8878 §3.1.1.3.2) for `sequences`.
/// `None` only when a sequence is outside what the format can express.
pub fn encode_sequences_with_history(
    sequences: &[EncodedSequence],
    previous: &EncoderTables,
    out: &mut Vec<u8>,
) -> Option<EncoderTables> {
    let count = sequences.len();
    match count {
        0..128 => out.push(u8::try_from(count).ok()?),
        128..0x7F00 => out.extend_from_slice(&[
            u8::try_from((count >> 8) + 128).ok()?,
            u8::try_from(count & 0xFF).ok()?,
        ]),
        _ => {
            out.push(255);
            out.extend_from_slice(&u16::try_from(count - 0x7F00).ok()?.to_le_bytes());
        }
    }
    let Some(last) = count.checked_sub(1) else {
        return Some(EncoderTables::default());
    };
    let literal_codes: Vec<u8> = sequences
        .iter()
        .map(|sequence| literals_length_code(sequence.literals_length))
        .collect();
    let match_codes: Vec<u8> = sequences
        .iter()
        .map(|sequence| match_length_code(sequence.match_length))
        .collect();
    let offset_codes = sequences
        .iter()
        .map(|sequence| u8::try_from(sequence.offset_value.checked_ilog2()?).ok())
        .collect::<Option<Vec<u8>>>()?;
    let (literal_mode, literal_description, literal_table) = choose_table(
        &LITERALS_LENGTH_KIND,
        &literal_codes,
        previous.0[LITERALS_LENGTH].as_ref(),
    )?;
    let (offset_mode, offset_description, offset_table) =
        choose_table(&OFFSET_KIND, &offset_codes, previous.0[OFFSET].as_ref())?;
    let (match_mode, match_description, match_table) = choose_table(
        &MATCH_LENGTH_KIND,
        &match_codes,
        previous.0[MATCH_LENGTH].as_ref(),
    )?;
    out.push((literal_mode << 6) | (offset_mode << 4) | (match_mode << 2));
    out.extend_from_slice(&literal_description);
    out.extend_from_slice(&offset_description);
    out.extend_from_slice(&match_description);

    // About five bytes per sequence: three states and the extra bits.
    let mut writer = BitWriter::with_capacity(count * 5 + 16);
    // Extra bits go literals length, match length, offset: the reverse of
    // the order the decoder reads them in.
    let write_extras = |writer: &mut BitWriter, index: usize| -> Option<()> {
        let sequence = sequences.get(index)?;
        add_extra_bits(
            writer,
            &LITERALS_LENGTH_CODES,
            literal_codes[index],
            sequence.literals_length,
        )?;
        add_extra_bits(
            writer,
            &MATCH_LENGTH_CODES,
            match_codes[index],
            sequence.match_length,
        )?;
        // An offset code is its value's bit count: the extra bits are the
        // value below its top bit.
        let bits = offset_codes[index];
        writer.add(
            u64::from(sequence.offset_value - (1 << bits)),
            u32::from(bits),
        );
        Some(())
    };
    let mut match_state = match_table.initial_state(match_codes[last]);
    let mut offset_state = offset_table.initial_state(offset_codes[last]);
    let mut literal_state = literal_table.initial_state(literal_codes[last]);
    write_extras(&mut writer, last)?;
    for index in (0..last).rev() {
        offset_state = offset_table.encode(offset_state, offset_codes[index], &mut writer);
        match_state = match_table.encode(match_state, match_codes[index], &mut writer);
        literal_state = literal_table.encode(literal_state, literal_codes[index], &mut writer);
        write_extras(&mut writer, index)?;
    }
    match_table.flush(match_state, &mut writer);
    offset_table.flush(offset_state, &mut writer);
    literal_table.flush(literal_state, &mut writer);
    out.extend_from_slice(&writer.finish());
    Some(EncoderTables(
        [literal_table, offset_table, match_table].map(|table| match table {
            Cow::Owned(new_table) => Some(new_table),
            Cow::Borrowed(_) => None,
        }),
    ))
}

#[cfg(test)]
pub fn encode_sequences(sequences: &[EncodedSequence], out: &mut Vec<u8>) -> Option<()> {
    encode_sequences_with_history(sequences, &EncoderTables::default(), out).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{
        BlockBounds, EncodedSequence, LAST_LITERALS_LENGTH_CODE, LAST_MATCH_LENGTH_CODE,
        LITERALS_LENGTH_CODES, MATCH_LENGTH_CODES, SequenceState, code_for, copy_match,
        decode_sequences, encode_sequences, literals_length_code, match_length_code, offset_value,
        reserve,
    };
    use crate::frame::DecodeError;
    use std::collections::BTreeSet;

    /// The doubling copy equals the RFC's byte-at-a-time definition for
    /// every overlap: offsets shorter than, equal to and longer than the
    /// match, including offset 1 runs.
    #[test]
    fn copy_match_equals_a_bytewise_copy() {
        let history: Vec<u8> = (0..300_u16)
            .map(|i| u8::try_from(i * 7 % 251).unwrap())
            .collect();
        for offset in [1, 2, 3, 5, 7, 8, 16, 64, 255, 300] {
            for length in (0..=300).chain([1000, 70_000]) {
                let mut expected = history.clone();
                for _ in 0..length {
                    expected.push(expected[expected.len() - offset]);
                }
                let mut out = history.clone();
                copy_match(&mut out, offset, length);
                assert!(out == expected, "offset {offset}, length {length}");
            }
        }
    }

    /// Room is made up to the limit and never beyond it, and growth past
    /// the limit is refused without touching the output.
    #[test]
    fn reserve_never_allocates_past_the_limit() {
        let mut out = vec![7_u8; 40_000];
        reserve(&mut out, 30_000, 70_000).unwrap();
        // Doubling would ask for 80 000; the limit caps it at 70 000.
        assert!(
            (70_000..80_000).contains(&out.capacity()),
            "{}",
            out.capacity()
        );
        out.resize(70_000, 7);
        assert_eq!(
            reserve(&mut out, 1, 70_000),
            Err(DecodeError::OutputTooLarge)
        );
        assert_eq!(
            reserve(&mut out, usize::MAX, usize::MAX),
            Err(DecodeError::OutputTooLarge)
        );
        assert_eq!(out.len(), 70_000);
    }

    fn lcg(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 17
        }
    }

    #[test]
    fn length_codes_cover_their_ranges() {
        for codes in [&LITERALS_LENGTH_CODES[..], &MATCH_LENGTH_CODES[..]] {
            for (code, &(baseline, bits)) in codes.iter().enumerate() {
                let code = u8::try_from(code).unwrap();
                assert_eq!(code_for(codes, baseline), code);
                assert_eq!(code_for(codes, baseline + (1 << bits) - 1), code);
            }
        }
    }

    /// The encoder's search-free length codes equal the baseline search for
    /// every length up to twice the largest one a block can hold, and the
    /// last-code constants name the tables' last entries.
    #[test]
    fn search_free_length_codes_equal_the_search() {
        assert_eq!(
            usize::try_from(LAST_LITERALS_LENGTH_CODE).unwrap(),
            LITERALS_LENGTH_CODES.len() - 1
        );
        assert_eq!(
            usize::try_from(LAST_MATCH_LENGTH_CODE).unwrap(),
            MATCH_LENGTH_CODES.len() - 1
        );
        for value in 0..=2 * 131_072_u32 {
            assert_eq!(
                literals_length_code(value),
                code_for(&LITERALS_LENGTH_CODES, value),
                "literals length {value}"
            );
            if value >= 3 {
                assert_eq!(
                    match_length_code(value),
                    code_for(&MATCH_LENGTH_CODES, value),
                    "match length {value}"
                );
            }
        }
    }

    /// Every offset the encoder names resolves, through the decoder's own
    /// repeat-offset rules, to that offset with the same history afterwards.
    #[test]
    fn offset_values_invert_the_decoder_rules() {
        let mut next = lcg(3);
        let mut state = SequenceState::new().unwrap();
        let mut rep: [usize; 3] = [1, 4, 8];
        let mut kinds = BTreeSet::new();
        for step in 0..20_000 {
            let literals_length = usize::try_from(next() % 3).unwrap();
            let offset = match next() % 6 {
                0 => rep[0],
                1 => rep[1],
                2 => rep[2],
                3 => rep[0].saturating_sub(1).max(1),
                _ => 1 + usize::try_from(next() % 5_000).unwrap(),
            };
            let (value, next_rep) = offset_value(offset, literals_length, rep);
            kinds.insert(value.min(4));
            let resolved = state
                .resolve_offset(
                    u64::try_from(value).unwrap(),
                    u64::try_from(literals_length).unwrap(),
                )
                .unwrap();
            assert_eq!(resolved, offset, "step {step}");
            assert_eq!(state.repeat_offsets, next_rep, "step {step}");
            rep = next_rep;
        }
        assert_eq!(
            kinds,
            BTreeSet::from([1, 2, 3, 4]),
            "every offset value kind"
        );
    }

    /// Encodes random sequences over a history, decodes them with the
    /// decoder, and compares with executing the sequences directly.
    fn round_trip(sequences: &[(usize, usize, usize)], seed: u64) -> u8 {
        let mut next = lcg(seed);
        let history: Vec<u8> = (0..70_000).map(|_| next().to_le_bytes()[0]).collect();
        let total_literals: usize = sequences.iter().map(|&(literals, _, _)| literals).sum();
        let literals: Vec<u8> = (0..total_literals + 9)
            .map(|_| next().to_le_bytes()[0])
            .collect();
        let mut expected = history.clone();
        let mut encoded = Vec::new();
        let mut rep = [1, 4, 8];
        let mut literal_pos = 0;
        for &(literals_length, offset, match_length) in sequences {
            expected.extend_from_slice(&literals[literal_pos..literal_pos + literals_length]);
            literal_pos += literals_length;
            copy_match(&mut expected, offset, match_length);
            let (value, next_rep) = offset_value(offset, literals_length, rep);
            rep = next_rep;
            encoded.push(EncodedSequence {
                literals_length: u32::try_from(literals_length).unwrap(),
                offset_value: u32::try_from(value).unwrap(),
                match_length: u32::try_from(match_length).unwrap(),
            });
        }
        expected.extend_from_slice(&literals[literal_pos..]);
        let mut section = Vec::new();
        encode_sequences(&encoded, &mut section).unwrap();
        let mut state = SequenceState::new().unwrap();
        let mut out = history;
        let bounds = BlockBounds {
            frame_start: 0,
            window: usize::MAX,
            block_maximum: usize::MAX,
            limit: usize::MAX,
        };
        decode_sequences(&section, &literals, &mut state, &mut out, bounds).unwrap();
        assert_eq!(out, expected);
        // The modes byte follows the 1- or 2-byte sequence count.
        section[if sequences.len() < 128 { 1 } else { 2 }]
    }

    /// A sequence count that does not fit the bit stream, and sequences that
    /// want more literals than the block has, are malformed input
    /// (br-asupersync-t1fblr.8).
    #[test]
    fn a_wrong_sequence_count_and_missing_literals_are_refused() {
        let mut encoded = Vec::new();
        encode_sequences(
            &[
                EncodedSequence {
                    literals_length: 1,
                    offset_value: 103,
                    match_length: 5,
                },
                EncodedSequence {
                    literals_length: 2,
                    offset_value: 203,
                    match_length: 9,
                },
            ],
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded[0], 2, "the section starts with the count");
        let decode = |count: u8, literals: &[u8]| {
            let mut section = encoded.clone();
            section[0] = count;
            let mut out = vec![b'x'; 300];
            let bounds = BlockBounds {
                frame_start: 0,
                window: usize::MAX,
                block_maximum: usize::MAX,
                limit: usize::MAX,
            };
            let mut state = SequenceState::new().unwrap();
            decode_sequences(&section, literals, &mut state, &mut out, bounds).map(|()| out.len())
        };
        assert_eq!(decode(2, b"abc"), Ok(300 + 3 + 5 + 9));
        assert_eq!(
            decode(2, b"ab"),
            Err(DecodeError::Malformed("sequence reads past the literals"))
        );
        assert_eq!(
            decode(1, b"abc"),
            Err(DecodeError::Malformed(
                "sequence bitstream not exactly consumed"
            ))
        );
        // The third sequence is made of the zeros that follow the end of the
        // stream. What it says does not matter: it is refused.
        let third = decode(3, &b"l".repeat(70_000));
        assert!(matches!(third, Err(DecodeError::Malformed(_))), "{third:?}");
    }

    #[test]
    fn encoded_sequences_decode_in_every_mode() {
        let mut next = lcg(11);
        let mut modes = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
        let mut record = |byte: u8| {
            for (slot, shift) in modes.iter_mut().zip([6, 4, 2]) {
                slot.insert((byte >> shift) & 3);
            }
        };
        // One repeated shape: RLE for all three types (offset 1 is repeat
        // offset 1 from the start, so every offset value is 1).
        record(round_trip(&[(4, 1, 20); 50], 1));
        // A few varied sequences: the predefined tables are cheapest.
        let few: Vec<(usize, usize, usize)> =
            (0..6).map(|i| (i + 1, 100 + 37 * i, 3 + i)).collect();
        record(round_trip(&few, 2));
        // Many sequences, skewed lengths and long offsets: described tables.
        for case in 0..20_u64 {
            let count = 50 + usize::try_from(next() % 900).unwrap();
            let sequences: Vec<(usize, usize, usize)> = (0..count)
                .map(|_| {
                    let literals = usize::try_from(next() % 8).unwrap()
                        * usize::from(next().is_multiple_of(3));
                    let offset = 1 + usize::try_from(next() % 60_000).unwrap();
                    let length = 3
                        + usize::try_from(next().trailing_zeros()).unwrap()
                        + usize::try_from(next() % 4).unwrap();
                    (literals, offset, length)
                })
                .collect();
            record(round_trip(&sequences, 100 + case));
        }
        for (name, seen) in ["literals length", "offset", "match length"]
            .iter()
            .zip(&modes)
        {
            assert_eq!(seen, &BTreeSet::from([0, 1, 2]), "{name} modes");
        }
    }

    #[test]
    fn repeated_tables_follow_only_committed_nonempty_sections() {
        use super::{EncoderTables, encode_sequences_with_history};

        let mut previous = EncoderTables::default();
        let mut decoder = SequenceState::new().unwrap();
        let mut out = vec![42; 32];
        let shapes: Vec<_> = (0..120)
            .map(|index| EncodedSequence {
                literals_length: 2 + u32::from(index % 3 == 0),
                offset_value: 4,
                match_length: 4 + u32::from(index % 5 == 0),
            })
            .collect();
        let mut changed = shapes.clone();
        changed[0].offset_value = 12;
        // The prior custom tables do not contain these length codes. A short
        // section selects predefined tables, which can themselves be repeated.
        let small = [
            EncodedSequence {
                literals_length: 0,
                offset_value: 4,
                match_length: 3,
            },
            EncodedSequence {
                literals_length: 1,
                offset_value: 4,
                match_length: 8,
            },
        ];
        for (step, block) in [&shapes[..], &[], &shapes, &changed, &small, &small]
            .into_iter()
            .enumerate()
        {
            let mut section = Vec::new();
            let updates = encode_sequences_with_history(block, &previous, &mut section).unwrap();
            if step == 0 {
                assert_eq!(section[1], 0x98, "described, RLE, described");
            } else if step == 2 {
                assert_eq!(
                    section[1], 0xfc,
                    "all three tables repeat after an empty section"
                );
            } else if step == 3 {
                assert_ne!(
                    (section[1] >> 4) & 3,
                    3,
                    "new offset code cannot use prior RLE"
                );
            } else if step == 4 {
                assert_eq!(
                    section[1] & 0xcc,
                    0,
                    "both length tables must be predefined"
                );
            } else if step == 5 {
                assert_eq!(
                    section[1], 0xfc,
                    "repeat the new predefined tables plus RLE"
                );
            }
            let mut expected = out.clone();
            let mut literals = Vec::new();
            for sequence in block {
                for _ in 0..sequence.literals_length {
                    let byte = expected.len().to_le_bytes()[0];
                    literals.push(byte);
                    expected.push(byte);
                }
                // All fixture offsets are explicit (offset_value = distance + 3).
                let distance = usize::try_from(sequence.offset_value - 3).unwrap();
                for _ in 0..sequence.match_length {
                    expected.push(expected[expected.len() - distance]);
                }
            }
            let bounds = BlockBounds {
                frame_start: 0,
                window: 1 << 20,
                block_maximum: 128 << 10,
                limit: 1 << 20,
            };
            decode_sequences(&section, &literals, &mut decoder, &mut out, bounds).unwrap();
            assert_eq!(out, expected);
            previous.apply(updates);
            if step == 0 {
                // An outer block may discard this candidate and emit raw data.
                // Building a replacement table must not mutate frame history.
                let mut discarded = Vec::new();
                let _ = encode_sequences_with_history(&changed, &previous, &mut discarded).unwrap();
            }
        }
    }

    #[test]
    fn an_empty_section_is_one_zero_byte() {
        let mut section = Vec::new();
        encode_sequences(&[], &mut section).unwrap();
        assert_eq!(section, [0]);
    }

    /// A sequence's literals are refused before they would carry the block
    /// past Block_Maximum_Size, not after, when its match is checked.
    #[test]
    fn block_output_never_passes_the_block_maximum() {
        let mut section = Vec::new();
        encode_sequences(
            &[
                EncodedSequence {
                    literals_length: 1,
                    offset_value: 4,
                    match_length: 1000,
                },
                EncodedSequence {
                    literals_length: 100,
                    offset_value: 1,
                    match_length: 3,
                },
            ],
            &mut section,
        )
        .unwrap();
        let bounds = BlockBounds {
            frame_start: 0,
            window: 1024,
            block_maximum: 1024,
            limit: 1 << 20,
        };
        let mut state = SequenceState::new().unwrap();
        let mut out = Vec::new();
        assert_eq!(
            decode_sequences(&section, &[b'a'; 101], &mut state, &mut out, bounds),
            Err(DecodeError::Malformed(
                "block output exceeds Block_Maximum_Size"
            ))
        );
        assert_eq!(out, [b'a'; 1001]);
    }
}
