//! Real libzstd frames using either external raw content or a formatted
//! dictionary trained on 160 instances of the same small-record schema.

use asupersync_zstd::{
    DecodeError, DecodeLimits, Dictionary, StreamDecoder, StreamStatus, decode_all,
    decode_all_with_dictionary,
};
use std::fmt::Write as _;

const TRAINED: &[u8] = include_bytes!("vectors/dictionary_v1.zdict");

fn sample(i: usize) -> Vec<u8> {
    let mut lines = String::new();
    for j in 0..14 {
        writeln!(
            lines,
            "job={:03} region={:02} stream=object/{:02} action=commit stage=finalizing sequence={:06}",
            i % 32,
            j % 7,
            (i + j) % 55,
            i + j
        )
        .unwrap();
    }
    lines.into_bytes()
}

fn source_frame(bytes: &[u8], dict: &[u8]) -> Vec<u8> {
    zstd::bulk::Compressor::with_dictionary(3, dict)
        .unwrap()
        .compress(bytes)
        .unwrap()
}

fn fragmented(input: &[u8], dictionary: Dictionary, limit: usize) -> Result<Vec<u8>, DecodeError> {
    let mut decoder = StreamDecoder::with_dictionary(DecodeLimits::new(limit), dictionary);
    let mut data = Vec::new();
    let mut buf = [0; 13];
    for chunk in input.chunks(5) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let step = decoder.decode(rest, &mut buf)?;
            rest = &rest[step.input_read..];
            data.extend_from_slice(&buf[..step.output_written]);
        }
    }
    loop {
        let step = decoder.finish(&mut buf)?;
        data.extend_from_slice(&buf[..step.output_written]);
        if step.status == StreamStatus::Finished {
            return Ok(data);
        }
    }
}

#[test]
fn upstream_dictionary_frames_round_trip_with_fragmented_and_bulk_decoders() {
    let raw = [sample(124), sample(22)].concat();
    for (dict, id) in [(&raw[..], 0), (TRAINED, 123_456)] {
        let d = Dictionary::parse(dict, dict.len()).unwrap();
        assert_eq!(d.id(), id);
        let plain = sample(901);
        let frame = source_frame(&plain, dict);
        let limits = DecodeLimits::new(plain.len());
        assert!(decode_all(&frame, &limits).is_err());
        assert_eq!(
            decode_all_with_dictionary(&frame, &limits, &d).unwrap(),
            plain
        );
        let (both, expected) = (frame.repeat(2), plain.repeat(2));
        assert_eq!(
            fragmented(&both, d.clone(), expected.len()).unwrap(),
            expected
        );
        assert_eq!(
            fragmented(&both, d, expected.len() - 1),
            Err(DecodeError::OutputTooLarge)
        );
    }
}

#[test]
fn refuses_dictionary_id_mismatch_in_both_decoders_and_bounds_preparation() {
    assert!(Dictionary::parse(TRAINED, TRAINED.len() - 1).is_err());
    assert!(Dictionary::from_raw_content(b"tiny", 4).is_err());
    let data = sample(901);
    let encoded = source_frame(&data, TRAINED);
    let mut other = TRAINED.to_vec();
    other[4] ^= 1;
    let wrong = Dictionary::parse(&other, other.len()).unwrap();
    let expected = Err(DecodeError::Malformed("frame dictionary ID mismatch"));
    assert_eq!(
        decode_all_with_dictionary(&encoded, &DecodeLimits::new(data.len()), &wrong),
        expected
    );
    assert_eq!(fragmented(&encoded, wrong, data.len()), expected);
    for n in 0..TRAINED.len() {
        let _ = Dictionary::parse(&TRAINED[..n], TRAINED.len());
    }
}

#[test]
fn upstream_decodes_independent_frames_written_with_one_prepared_encoder() {
    use asupersync_zstd::{DictionaryEncoder, EncodeParams, Level, encode_all};
    let raw = [sample(124), sample(22)].concat();
    for bytes in [raw.as_slice(), TRAINED] {
        let dict = Dictionary::parse(bytes, bytes.len()).unwrap();
        let encoder = DictionaryEncoder::new(dict.clone());
        let mut oracle = zstd::bulk::Decompressor::with_dictionary(bytes).unwrap();
        for level in [Level::Fast, Level::DoubleFast, Level::Store] {
            let params = EncodeParams::new(level);
            for plain in [Vec::new(), sample(124), sample(901), sample(2).repeat(260)] {
                let frame = encoder.encode_all(&plain, &params);
                assert_eq!(
                    oracle.decompress(&frame, plain.len().max(1)).unwrap(),
                    plain
                );
                assert_eq!(
                    decode_all_with_dictionary(&frame, &DecodeLimits::new(plain.len()), &dict)
                        .unwrap(),
                    plain
                );
            }
        }
        let plain = sample(124);
        let params = EncodeParams::new(Level::DoubleFast);
        let with_dictionary = encoder.encode_all(&plain, &params);
        let baseline = encode_all(&plain, &params);
        assert!(
            with_dictionary.len() < baseline.len(),
            "dictionary={} plain={} dict_frame={} plain_frame={}",
            dict.id(),
            plain.len(),
            with_dictionary.len(),
            baseline.len()
        );
    }
}
