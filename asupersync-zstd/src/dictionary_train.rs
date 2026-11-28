//! Bounded raw-content dictionary training for collections of independent files.

use std::fmt;
use std::mem::size_of;

const WORD: usize = 8;
const SEGMENT: usize = 64;
const WORDS_PER_SEGMENT: usize = SEGMENT - WORD + 1;

/// Caller-selected limits for training one dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DictionaryTrainingLimits {
    /// Maximum number of sample slices, including empty files.
    pub max_samples: usize,
    /// Maximum sum of all sample lengths in bytes.
    pub max_sample_bytes: usize,
    /// Maximum bytes requested for the temporary word and segment tables.
    /// The borrowed samples, result vector, allocator overhead, and fixed
    /// stack buffers are outside this limit.
    pub max_working_bytes: usize,
    /// Maximum result size in bytes. A value below eight disables training.
    pub max_dictionary_bytes: usize,
}

impl DictionaryTrainingLimits {
    /// Set the independent sample, input, scratch-space, and result bounds.
    #[must_use]
    pub const fn new(
        max_samples: usize,
        max_sample_bytes: usize,
        max_working_bytes: usize,
        max_dictionary_bytes: usize,
    ) -> Self {
        Self {
            max_samples,
            max_sample_bytes,
            max_working_bytes,
            max_dictionary_bytes,
        }
    }
}

/// Why the supplied training set could not be processed within its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DictionaryTrainingError {
    /// The number of supplied sample slices exceeds the limit.
    SampleCount,
    /// The samples together exceed the total byte budget.
    SampleBytes,
    /// The exact-size scratch tables exceed the working-space budget.
    WorkingBytes,
    /// Storage for an admitted table or result could not be reserved.
    Allocation,
}

impl fmt::Display for DictionaryTrainingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SampleCount => "dictionary training sample count exceeds limit",
            Self::SampleBytes => "dictionary training sample bytes exceed limit",
            Self::WorkingBytes => "dictionary training working space exceeds limit",
            Self::Allocation => "dictionary training allocation failed",
        })
    }
}

impl std::error::Error for DictionaryTrainingError {}

struct Candidate {
    score: usize,
    document: usize,
    start: usize,
}

// All eight bytes identify a word, so document counts do not depend on hash
// collisions. After deduplicating (word, document), compact the same table
// in place to (word, frequency).
fn document_frequencies(words: &mut Vec<(u64, usize)>) {
    words.sort_unstable();
    words.dedup();
    let mut written = 0;
    for index in 0..words.len() {
        let word = words[index].0;
        if written > 0 && words[written - 1].0 == word {
            words[written - 1].1 += 1;
        } else {
            words[written] = (word, 1);
            written += 1;
        }
    }
    words.truncate(written);
    words.retain(|(_, frequency)| *frequency >= 2);
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight-byte training window"))
}

// Return each reusable word position at most once per segment, even inside
// highly repetitive files. Frequencies become zero once a word is covered.
fn shared_words<'a>(
    segment: &[u8],
    words: &[(u64, usize)],
    scratch: &'a mut [usize; WORDS_PER_SEGMENT],
) -> &'a [usize] {
    let mut count = 0;
    for bytes in segment.windows(WORD) {
        if let Ok(index) = words.binary_search_by_key(&word(bytes), |entry| entry.0) {
            scratch[count] = index;
            count += 1;
        }
    }
    let found = &mut scratch[..count];
    found.sort_unstable();
    let mut unique = 0;
    for index in 0..found.len() {
        if unique == 0 || found[unique - 1] != found[index] {
            found[unique] = found[index];
            unique += 1;
        }
    }
    &found[..unique]
}

fn reserve<T>(capacity: usize) -> Result<Vec<T>, DictionaryTrainingError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity)
        .map_err(|_| DictionaryTrainingError::Allocation)?;
    Ok(values)
}

/// Train raw initial history for many small, independently compressed files.
///
/// This COVER-style selection scores overlapping segments of up to 64 bytes
/// by the number of distinct sample files containing their eight-byte words.
/// Ties favor earlier samples and offsets. Each segment is rescored against
/// the words already covered; it must retain at least half its original score.
/// The best segments are placed at the end for short match distances. Words
/// and selected segments never span input-file boundaries.
///
/// Training is deterministic for identical ordered samples and limits. Empty
/// output indicates that fewer than two eligible files, insufficient space
/// for eight bytes, or no reusable words made a dictionary worthwhile. Pass
/// nonempty output to [`crate::Dictionary::from_raw_content`]. For `n` input
/// bytes, sorting and bounded segment scoring take O(n log n) worst-case time.
pub fn train_raw_dictionary(
    samples: &[&[u8]],
    limits: DictionaryTrainingLimits,
) -> Result<Vec<u8>, DictionaryTrainingError> {
    use DictionaryTrainingError::{SampleBytes, SampleCount, WorkingBytes};

    if samples.len() > limits.max_samples {
        return Err(SampleCount);
    }
    let mut bytes = 0usize;
    let mut word_count = 0usize;
    let mut candidate_count = 0usize;
    let mut eligible = 0usize;
    let segment_len = limits.max_dictionary_bytes.clamp(WORD, SEGMENT);
    let stride = segment_len / 2;
    for sample in samples {
        bytes = bytes.checked_add(sample.len()).ok_or(SampleBytes)?;
        if bytes > limits.max_sample_bytes {
            return Err(SampleBytes);
        }
        if sample.len() >= WORD {
            eligible += 1;
            word_count += sample.len() - WORD + 1;
            candidate_count += 1 + sample.len().saturating_sub(segment_len).div_ceil(stride);
        }
    }
    if eligible < 2 || limits.max_dictionary_bytes < WORD {
        return Ok(Vec::new());
    }

    let table_bytes = word_count
        .checked_mul(size_of::<(u64, usize)>())
        .ok_or(WorkingBytes)?;
    let segment_bytes = candidate_count
        .checked_mul(size_of::<Candidate>())
        .ok_or(WorkingBytes)?;
    if table_bytes.checked_add(segment_bytes).ok_or(WorkingBytes)? > limits.max_working_bytes {
        return Err(WorkingBytes);
    }
    let mut words = reserve(word_count)?;
    for (document, sample) in samples.iter().enumerate() {
        words.extend(sample.windows(WORD).map(|bytes| (word(bytes), document)));
    }
    document_frequencies(&mut words);
    if words.is_empty() {
        return Ok(Vec::new());
    }

    let mut candidates = reserve(candidate_count)?;
    let mut scratch = [0; WORDS_PER_SEGMENT];
    for (document, sample) in samples.iter().enumerate().filter(|(_, s)| s.len() >= WORD) {
        let len = segment_len.min(sample.len());
        let last = sample.len() - len;
        for slot in 0..=last.div_ceil(stride) {
            let start = slot.saturating_mul(stride).min(last);
            let indices = shared_words(&sample[start..start + len], &words, &mut scratch);
            let score = indices.iter().map(|&i| words[i].1).sum();
            if score > 0 {
                candidates.push(Candidate {
                    score,
                    document,
                    start,
                });
            }
        }
    }
    candidates.sort_unstable_by_key(|c| (std::cmp::Reverse(c.score), c.document, c.start));
    let capacity = limits.max_dictionary_bytes.min(bytes);
    let mut output = reserve(capacity)?;
    for candidate in candidates {
        let sample = samples[candidate.document];
        let len = segment_len.min(sample.len());
        if len > capacity - output.len() {
            continue;
        }
        let segment = &sample[candidate.start..candidate.start + len];
        let indices = shared_words(segment, &words, &mut scratch);
        let remaining: usize = indices.iter().map(|&i| words[i].1).sum();
        if remaining >= candidate.score.div_ceil(2) {
            output.extend(segment.iter().rev().copied());
            for &index in indices {
                words[index].1 = 0;
            }
            if capacity - output.len() < WORD {
                break;
            }
        }
    }
    output.reverse();
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DecodeLimits, Dictionary, DictionaryEncoder, EncodeParams, Level,
        decode_all_with_dictionary, encode_all,
    };

    fn sample(id: usize) -> Vec<u8> {
        format!(
            r#"{{"schema":"io.example.telemetry.v2","resource":{{"deployment_environment":"production","service_namespace":"accounts","service_instance":"worker-{id:04}"}},"attributes":{{"http_request_method":"GET","http_response_status_code":200,"server_address":"api-{region}.example.test","url_path":"/v1/accounts/{id}/transactions","request_id":"req-{id:08x}"}},"events":[{{"name":"transaction.completed","duration_microseconds":{duration}}}]}}"#,
            region = id % 5, duration = id * 19,
        ).into_bytes()
    }

    #[test]
    fn training_respects_count_input_work_and_result_budgets() {
        let samples: &[&[u8]] = &[b"abcdefgh", b"abcdefgh"];
        let needed = 2 * (size_of::<(u64, usize)>() + size_of::<Candidate>());
        let limits = DictionaryTrainingLimits::new(2, 16, needed, 8);
        assert_eq!(train_raw_dictionary(samples, limits).unwrap(), b"abcdefgh");
        assert_eq!(
            train_raw_dictionary(
                samples,
                DictionaryTrainingLimits {
                    max_samples: 1,
                    ..limits
                }
            ),
            Err(DictionaryTrainingError::SampleCount)
        );
        assert_eq!(
            train_raw_dictionary(
                samples,
                DictionaryTrainingLimits {
                    max_sample_bytes: 15,
                    ..limits
                }
            ),
            Err(DictionaryTrainingError::SampleBytes)
        );
        assert_eq!(
            train_raw_dictionary(
                samples,
                DictionaryTrainingLimits {
                    max_working_bytes: needed - 1,
                    ..limits
                }
            ),
            Err(DictionaryTrainingError::WorkingBytes)
        );
        assert!(
            train_raw_dictionary(
                samples,
                DictionaryTrainingLimits {
                    max_dictionary_bytes: 7,
                    ..limits
                }
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            train_raw_dictionary(
                &[b"x", b"", b"1234567"],
                DictionaryTrainingLimits::new(3, 8, 0, 256)
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            train_raw_dictionary(
                &[b"singledocument"],
                DictionaryTrainingLimits::new(1, 32, 0, 256)
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn words_are_counted_per_file_and_never_across_files() {
        let noise = b"NOISE!!!".repeat(80);
        let common = b"reusable";
        let limits = DictionaryTrainingLimits::new(6, 4096, 1 << 18, 8);
        assert_eq!(
            train_raw_dictionary(&[&noise, common, common], limits).unwrap(),
            common
        );
        assert!(
            train_raw_dictionary(&[b"1234", b"5678", b"12345678"], limits)
                .unwrap()
                .is_empty()
        );
        let only = b"abcd1234".repeat(8);
        let duplicates: &[&[u8]] = &[&only, &only, &only];
        let dictionary = train_raw_dictionary(
            duplicates,
            DictionaryTrainingLimits {
                max_dictionary_bytes: 256,
                ..limits
            },
        )
        .unwrap();
        assert_eq!(dictionary, only);
    }

    #[test]
    fn training_saves_transfer_bytes_after_sending_dictionary_once() {
        let training: Vec<_> = (0..32).map(sample).collect();
        let samples: Vec<_> = training.iter().map(Vec::as_slice).collect();
        let limits = DictionaryTrainingLimits::new(32, 32 * 1024, 2 * 1024 * 1024, 2048);
        let bytes = train_raw_dictionary(&samples, limits).unwrap();
        assert_eq!(bytes, train_raw_dictionary(&samples, limits).unwrap());
        assert!((WORD..=limits.max_dictionary_bytes).contains(&bytes.len()));
        let dictionary = Dictionary::from_raw_content(&bytes, bytes.len()).unwrap();
        let encoder = DictionaryEncoder::new(dictionary.clone());
        let params = EncodeParams::new(Level::Fast);
        let mut ordinary = 0;
        let mut trained = bytes.len();
        for id in 1000..1128 {
            let plain = sample(id);
            ordinary += encode_all(&plain, &params).len();
            let frame = encoder.encode_all(&plain, &params);
            trained += frame.len();
            assert_eq!(
                decode_all_with_dictionary(&frame, &DecodeLimits::new(plain.len()), &dictionary)
                    .unwrap(),
                plain
            );
        }
        assert!(
            trained < ordinary,
            "dictionary plus frames: {trained}, ordinary frames: {ordinary}"
        );
    }
}
