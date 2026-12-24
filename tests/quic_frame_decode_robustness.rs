//! `QuicFrame::decode` robustness / fuzz coverage (arq-quic-epic b0k8qo.1.2).
//!
//! The QUIC application data plane carries unreliable fountain symbols inside
//! DATAGRAM frames, so the frame decoder is exposed to arbitrary — potentially
//! adversarial / Byzantine — packet bytes off the wire. The existing
//! `QuicFrameFuzzer` (tests/atp/quic/fuzz_harness.rs) re-implements per-frame
//! parsing and predates the DATAGRAM variant; it never drives the real
//! `quic_native::quic_frames::QuicFrame::decode`. This file closes that gap with
//! a deterministic (seeded) robustness suite over the actual codec:
//!
//! - decoding arbitrary byte buffers never panics and always terminates;
//! - unknown frame types fail closed with `UnknownFrameType`, not a panic;
//! - a truncated / oversized DATAGRAM length prefix yields `UnexpectedEof`
//!   without over-allocating (the decoder checks `remaining` before copying);
//! - the DATAGRAM round-trip is an identity across a payload-size matrix;
//! - a packed stream of valid frames decodes sequentially and terminates;
//! - every frame type and every packet header comes back unchanged, and is
//!   refused when the packet ends inside it;
//! - whatever decodes from arbitrary bytes encodes to an equal value.
//!
//! Deterministic: a fixed-seed xorshift PRNG generates the fuzz inputs, so the
//! suite is replayable.

#![allow(missing_docs)]

use asupersync::bytes::{Bytes, BytesMut};
use asupersync::net::atp::protocol::quic_frames::{
    AckRange, EcnCounts, QuicFrame, QuicFrameError, QuicFrameType,
};
use asupersync::net::atp::protocol::varint::{VARINT_MAX, VarInt};
use asupersync::net::quic_core::{
    ConnectionId, LongHeader, LongPacketType, PacketHeader, QuicCoreError, RetryHeader, ShortHeader,
};
use std::collections::BTreeSet;

/// Tiny deterministic xorshift64 PRNG so the fuzz inputs are replayable (the
/// lab-runtime forbids ambient randomness; we never call the OS RNG).
struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> Self {
        // xorshift requires a non-zero state.
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    /// A bounded random length in `0..=max`.
    fn len(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % (max + 1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn data(&mut self) -> Bytes {
        let len = self.len(100);
        Bytes::from(self.bytes(len))
    }

    /// A value whose varint takes one, two, four or eight bytes, equally often.
    fn varint(&mut self) -> VarInt {
        let bits = [6, 14, 30, 62][self.len(3)];
        VarInt(self.next_u64() >> (64 - bits))
    }

    fn connection_id(&mut self, min: usize) -> ConnectionId {
        let len = min + self.len(ConnectionId::MAX_LEN - min);
        ConnectionId::new(&self.bytes(len)).expect("at most 20 bytes")
    }

    /// Version 0 marks a Version Negotiation packet, which has no `PacketHeader`.
    fn version(&mut self) -> u32 {
        1 + (self.next_u64() >> 33) as u32
    }

    /// A packet number and its width on the wire in bytes.
    fn packet_number(&mut self) -> (u64, u8) {
        let width = 1 + self.len(3) as u8;
        (self.next_u64() >> (64 - 8 * u32::from(width)), width)
    }
}

/// Decode every frame out of `bytes`, returning how many frames parsed before
/// the buffer emptied or an error surfaced. Bounded iteration guarantees the
/// helper terminates even if a decoder bug failed to advance the cursor.
fn drain_decode(bytes: &[u8]) -> Result<usize, QuicFrameError> {
    let mut slice: &[u8] = bytes;
    let mut count = 0usize;
    // A frame consumes at least one byte (the type varint), so the buffer length
    // is a hard upper bound on the number of decode steps.
    let cap = bytes.len() + 1;
    for _ in 0..cap {
        match QuicFrame::decode(&mut slice)? {
            Some(_) => count += 1,
            None => return Ok(count),
        }
    }
    Ok(count)
}

#[test]
fn decoding_arbitrary_bytes_never_panics_and_terminates() {
    let mut rng = XorShift::new(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        let n = rng.len(96);
        let mut buf = Vec::with_capacity(n);
        for _ in 0..n {
            buf.push(rng.byte());
        }
        // The contract is "no panic, and terminate": decode returns Ok/Err for
        // every input. drain_decode's bounded loop also proves the cursor always
        // advances (a non-advancing Ok(Some) would be caught by the cap).
        let _ = drain_decode(&buf);
    }
}

#[test]
fn unknown_frame_type_fails_closed() {
    // 0x40 is a 2-byte varint prefix; 0x40 0x40 decodes to varint 0x40 (64),
    // which is not an assigned QUIC frame type in this codec.
    let mut slice: &[u8] = &[0x40, 0x40];
    match QuicFrame::decode(&mut slice) {
        Err(QuicFrameError::UnknownFrameType(value)) => assert_eq!(value, 0x40),
        other => panic!("expected UnknownFrameType(64), got {other:?}"),
    }
}

#[test]
fn truncated_datagram_length_prefix_is_unexpected_eof_without_over_alloc() {
    // Encode a large length-prefixed DATAGRAM, then hand the decoder only its
    // first few bytes. The declared length far exceeds `remaining`, so decode
    // must return UnexpectedEof — it checks remaining before copying, so it
    // neither panics nor allocates the declared (large) length.
    let frame = QuicFrame::Datagram {
        data: asupersync::bytes::Bytes::from(vec![0xABu8; 4096]),
    };
    let mut encoded = BytesMut::new();
    frame.encode(&mut encoded).expect("encode");
    let full = encoded.as_ref().to_vec();

    // Keep only the type byte + (partial) length/payload: far less than declared.
    let truncated = &full[..6.min(full.len())];
    let mut slice: &[u8] = truncated;
    match QuicFrame::decode(&mut slice) {
        Err(QuicFrameError::UnexpectedEof) => {}
        other => panic!("expected UnexpectedEof on truncated DATAGRAM, got {other:?}"),
    }
}

#[test]
fn datagram_round_trip_is_identity_across_payload_sizes() {
    let mut rng = XorShift::new(0xDEAD_BEEF_CAFE_F00D);
    for &size in &[
        0usize, 1, 2, 3, 7, 8, 63, 64, 127, 128, 255, 256, 1000, 1200,
    ] {
        let payload: Vec<u8> = (0..size).map(|_| rng.byte()).collect();
        let frame = QuicFrame::Datagram {
            data: asupersync::bytes::Bytes::from(payload.clone()),
        };
        let mut encoded = BytesMut::new();
        frame.encode(&mut encoded).expect("encode datagram");

        let bytes = encoded.as_ref().to_vec();
        let mut slice: &[u8] = &bytes;
        let decoded = QuicFrame::decode(&mut slice)
            .expect("decode ok")
            .expect("a frame is present");
        assert_eq!(decoded, frame, "round-trip identity for size={size}");
        // Length-prefixed (0x31) form is self-delimiting: nothing left over.
        assert!(slice.is_empty(), "decoder must consume exactly the frame");
    }
}

#[test]
fn packed_valid_frame_stream_decodes_sequentially_and_terminates() {
    // A realistic 1-RTT packet payload: control + datagram + padding tail.
    let frames = vec![
        QuicFrame::Ping,
        QuicFrame::Datagram {
            data: asupersync::bytes::Bytes::from_static(b"symbol-A"),
        },
        QuicFrame::Datagram {
            data: asupersync::bytes::Bytes::from_static(b"symbol-B"),
        },
    ];
    let mut encoded = BytesMut::new();
    for f in &frames {
        f.encode(&mut encoded).expect("encode");
    }
    let bytes = encoded.as_ref().to_vec();

    let count = drain_decode(&bytes).expect("packed stream decodes cleanly");
    assert_eq!(count, frames.len());
}

/// One valid frame of every type that the encoder writes, with random fields.
fn sample_frames(rng: &mut XorShift) -> Vec<QuicFrame> {
    let sequence_number = rng.varint();
    let mut frames = vec![
        QuicFrame::Padding {
            length: 1 + rng.len(40),
        },
        QuicFrame::Ping,
        QuicFrame::ResetStream {
            stream_id: rng.varint(),
            error_code: rng.varint(),
            final_size: rng.varint(),
        },
        QuicFrame::StopSending {
            stream_id: rng.varint(),
            error_code: rng.varint(),
        },
        QuicFrame::Crypto {
            offset: VarInt(rng.varint().value() / 2),
            data: rng.data(),
        },
        QuicFrame::NewToken { token: rng.data() },
        QuicFrame::MaxData {
            maximum_data: rng.varint(),
        },
        QuicFrame::MaxStreamData {
            stream_id: rng.varint(),
            maximum_stream_data: rng.varint(),
        },
        QuicFrame::DataBlocked {
            maximum_data: rng.varint(),
        },
        QuicFrame::StreamDataBlocked {
            stream_id: rng.varint(),
            maximum_stream_data: rng.varint(),
        },
        QuicFrame::NewConnectionId {
            sequence_number,
            retire_prior_to: VarInt(sequence_number.value() / 2),
            connection_id: rng.connection_id(1),
            stateless_reset_token: std::array::from_fn(|_| rng.byte()),
        },
        QuicFrame::RetireConnectionId {
            sequence_number: rng.varint(),
        },
        QuicFrame::PathChallenge {
            data: std::array::from_fn(|_| rng.byte()),
        },
        QuicFrame::PathResponse {
            data: std::array::from_fn(|_| rng.byte()),
        },
        QuicFrame::HandshakeDone,
        QuicFrame::Datagram { data: rng.data() },
    ];
    for flag in [false, true] {
        let ack_ranges: Vec<AckRange> = (0..rng.len(5))
            .map(|_| AckRange {
                gap: rng.varint(),
                ack_range_length: rng.varint(),
            })
            .collect();
        frames.extend([
            QuicFrame::Ack {
                largest_acknowledged: rng.varint(),
                ack_delay: rng.varint(),
                ack_range_count: VarInt(ack_ranges.len() as u64),
                first_ack_range: rng.varint(),
                ack_ranges,
                ecn_counts: flag.then(|| EcnCounts {
                    ect0_count: rng.varint(),
                    ect1_count: rng.varint(),
                    ecn_ce_count: rng.varint(),
                }),
            },
            QuicFrame::MaxStreams {
                maximum_streams: rng.varint(),
                bidirectional: flag,
            },
            QuicFrame::StreamsBlocked {
                maximum_streams: rng.varint(),
                bidirectional: flag,
            },
            QuicFrame::ConnectionClose {
                error_code: rng.varint(),
                frame_type: flag.then(|| rng.varint()),
                reason_phrase: rng.data(),
            },
        ]);
        for fin in [false, true] {
            frames.push(QuicFrame::Stream {
                stream_id: rng.varint(),
                offset: flag.then(|| rng.varint()),
                data: rng.data(),
                fin,
            });
        }
    }
    frames
}

fn encoded(frame: &QuicFrame) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame.encode(&mut out).expect("a valid frame encodes");
    out.to_vec()
}

/// STREAM and DATAGRAM frames without a length field, which run to the end of the packet. The
/// encoder never writes them.
const WITHOUT_LENGTH: [u8; 5] = [0x08, 0x09, 0x0c, 0x0d, 0x30];

#[test]
fn every_frame_type_comes_back_unchanged_and_leaves_the_next_frame_alone() {
    let mut rng = XorShift::new(0x0123_4567_89AB_CDEF);
    let mut written = BTreeSet::new();
    for _ in 0..500 {
        for frame in sample_frames(&mut rng) {
            let mut packet = encoded(&frame);
            written.insert(packet[0]);
            packet.push(0x01);
            let mut rest: &[u8] = &packet;
            assert_eq!(QuicFrame::decode(&mut rest), Ok(Some(frame)));
            assert_eq!(rest, [0x01]);
        }
    }
    // A type that the decoder learns later has to join `sample_frames`.
    let known: BTreeSet<u8> = (0..0x40)
        .filter(|&code| QuicFrameType::from_varint(VarInt(u64::from(code))).is_ok())
        .filter(|code| !WITHOUT_LENGTH.contains(code))
        .collect();
    assert_eq!(written, known);
}

#[test]
fn a_frame_without_a_length_takes_the_rest_of_the_packet() {
    let data = Bytes::from_static(b"\x01\x01\x01");
    for code in WITHOUT_LENGTH {
        let has_offset = code & 0x04 != 0;
        let expected = if code == 0x30 {
            QuicFrame::Datagram { data: data.clone() }
        } else {
            QuicFrame::Stream {
                stream_id: VarInt(4),
                offset: has_offset.then_some(VarInt(9)),
                data: data.clone(),
                fin: code & 0x01 != 0,
            }
        };
        let fields: &[u8] = match (code, has_offset) {
            (0x30, _) => &[],
            (_, true) => &[4, 9],
            (_, false) => &[4],
        };
        let packet = [&[code], fields, &data[..]].concat();
        let mut rest: &[u8] = &packet;
        assert_eq!(QuicFrame::decode(&mut rest), Ok(Some(expected)));
        assert!(rest.is_empty(), "type {code:#x} leaves {rest:?}");
    }
}

#[test]
fn a_packet_that_ends_inside_a_frame_is_refused() {
    let mut rng = XorShift::new(0x005E_ED0F_C4A5);
    for _ in 0..50 {
        for frame in sample_frames(&mut rng) {
            if matches!(frame, QuicFrame::Padding { .. }) {
                continue; // Fewer zeros are shorter padding.
            }
            let packet = encoded(&frame);
            for end in 1..packet.len() {
                let mut rest = &packet[..end];
                assert_eq!(
                    QuicFrame::decode(&mut rest),
                    Err(QuicFrameError::UnexpectedEof),
                    "{frame:?} cut after {end} of {} bytes",
                    packet.len()
                );
            }
        }
    }
    // Only a packet that ends between two frames has no more frame.
    assert_eq!(QuicFrame::decode(&mut &[][..]), Ok(None));
}

#[test]
fn a_packet_that_ends_inside_a_frame_type_is_refused() {
    // The type is a varint: the first byte here announces two, four or eight.
    for packet in [&[0x40][..], &[0x80, 0, 0], &[0xc0, 0, 0, 0, 0, 0, 0]] {
        let mut rest = packet;
        assert_eq!(
            QuicFrame::decode(&mut rest),
            Err(QuicFrameError::UnexpectedEof),
            "{packet:02x?}"
        );
    }
}

/// Reserving memory for what these announce would end the test process.
#[test]
fn an_announced_count_beyond_the_packet_reserves_no_memory() {
    let mut largest = BytesMut::new();
    assert!(VarInt(VARINT_MAX).encode(&mut largest).is_ok());

    // ACK: largest acknowledged, delay, number of ranges, first range.
    let ack = [&[0x02, 0, 0], &largest[..], &[0]].concat();
    let mut rest: &[u8] = &ack;
    assert_eq!(
        QuicFrame::decode(&mut rest),
        Err(QuicFrameError::UnexpectedEof)
    );

    // Initial packet: version 1, two empty connection IDs, length of the token.
    let initial = [&[0xc0, 0, 0, 0, 1, 0, 0], &largest[..], &[0xab]].concat();
    assert_eq!(
        PacketHeader::decode(&initial, 0),
        Err(QuicCoreError::UnexpectedEof)
    );
}

#[test]
fn whatever_decodes_from_arbitrary_bytes_encodes_to_the_same_frame() {
    let mut rng = XorShift::new(0x000B_16B0_0B50);
    let mut accepted = BTreeSet::new();
    for _ in 0..50_000 {
        let len = 1 + rng.len(95);
        let mut packet = rng.bytes(len);
        packet[0] %= 0x32; // All assigned types lie below.
        let mut rest: &[u8] = &packet;
        let Ok(Some(frame)) = QuicFrame::decode(&mut rest) else {
            continue;
        };
        accepted.insert(packet[0]);
        let again = encoded(&frame);
        let mut rest: &[u8] = &again;
        assert_eq!(QuicFrame::decode(&mut rest), Ok(Some(frame)));
        assert!(rest.is_empty());
    }
    // 0x00 to 0x1e, 0x30 and 0x31: without one of them, the loop says nothing about that type.
    assert_eq!(accepted.len(), 33, "accepted types: {accepted:02x?}");
}

/// One packet header of each kind, with random fields.
fn sample_headers(rng: &mut XorShift) -> Vec<PacketHeader> {
    let mut headers = Vec::new();
    for packet_type in [
        LongPacketType::Initial,
        LongPacketType::ZeroRtt,
        LongPacketType::Handshake,
    ] {
        let (packet_number, packet_number_len) = rng.packet_number();
        headers.push(PacketHeader::Long(LongHeader {
            packet_type,
            version: rng.version(),
            dst_cid: rng.connection_id(0),
            src_cid: rng.connection_id(0),
            token: match packet_type {
                LongPacketType::Initial => rng.data().to_vec(),
                _ => Vec::new(),
            },
            payload_length: 4 + rng.varint().value() / 2,
            packet_number,
            packet_number_len,
        }));
    }
    headers.push(PacketHeader::Retry(RetryHeader {
        version: rng.version(),
        dst_cid: rng.connection_id(0),
        src_cid: rng.connection_id(0),
        token: rng.data().to_vec(),
        integrity_tag: std::array::from_fn(|_| rng.byte()),
    }));
    let (packet_number, packet_number_len) = rng.packet_number();
    headers.push(PacketHeader::Short(ShortHeader {
        spin: rng.len(1) == 1,
        key_phase: rng.len(1) == 1,
        dst_cid: rng.connection_id(0),
        packet_number,
        packet_number_len,
    }));
    headers
}

#[test]
fn every_packet_header_comes_back_unchanged_and_a_cut_one_is_refused() {
    let mut rng = XorShift::new(0xFACE_FEED);
    for _ in 0..500 {
        for header in sample_headers(&mut rng) {
            let mut packet = Vec::new();
            header.encode(&mut packet).expect("a valid header encodes");
            let used = packet.len();
            // A short header does not say how long its connection ID is; the receiver knows.
            let short_dcid_len = match &header {
                PacketHeader::Short(short) => short.dst_cid.len(),
                _ => 0,
            };
            // A Retry packet has no length and runs to the end of the datagram.
            if !matches!(header, PacketHeader::Retry(_)) {
                for end in 0..used {
                    assert_eq!(
                        PacketHeader::decode(&packet[..end], short_dcid_len),
                        Err(QuicCoreError::UnexpectedEof),
                        "{header:?} cut after {end} of {used} bytes"
                    );
                }
                packet.extend_from_slice(b"payload");
            }
            assert_eq!(
                PacketHeader::decode(&packet, short_dcid_len),
                Ok((header, used))
            );
        }
    }
}

#[test]
fn whatever_decodes_as_a_packet_header_encodes_to_the_same_header() {
    let mut rng = XorShift::new(0x0D15_EA5E);
    let mut accepted = [0_u32; 5];
    for round in 0..50_000 {
        // Random bytes hardly ever form an Initial packet. So every second input is a valid
        // header with up to three bytes changed.
        let packet = if round % 2 == 0 {
            let len = rng.len(80);
            rng.bytes(len)
        } else {
            let mut packet = Vec::new();
            sample_headers(&mut rng)
                .swap_remove(rng.len(4))
                .encode(&mut packet)
                .expect("a valid header encodes");
            for _ in 0..rng.len(3) {
                let at = rng.len(packet.len() - 1);
                packet[at] = rng.byte();
            }
            packet
        };
        let short_dcid_len = rng.len(23);
        let Ok((header, used)) = PacketHeader::decode(&packet, short_dcid_len) else {
            continue;
        };
        assert!(used <= packet.len());
        accepted[match &header {
            PacketHeader::Long(long) => long.packet_type as usize,
            PacketHeader::Retry(_) => LongPacketType::Retry as usize,
            PacketHeader::Short(_) => 4,
        }] += 1;
        let mut again = Vec::new();
        header.encode(&mut again).expect("a decoded header encodes");
        assert_eq!(
            PacketHeader::decode(&again, short_dcid_len),
            Ok((header, again.len()))
        );
    }
    assert!(accepted.iter().all(|&count| count >= 500), "{accepted:?}");
}
