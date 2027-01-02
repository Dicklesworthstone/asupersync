mod tests {
    use super::*;
    use crate::bytes::BytesMut;
    use crate::codec::Decoder;
    use crate::net::atp::protocol::codec::AtpFrameCodec;
    use crate::net::atp::transport_common::merkle;

    fn empty(kind: FrameType) -> Frame {
        Frame::empty(kind).expect("empty frame")
    }

    fn message(kind: FrameType, size: usize) -> ControlMessage {
        ControlMessage::new(kind, &"x".repeat(size)).expect("bounded JSON")
    }

    fn fragments(message: &ControlMessage) -> Vec<Frame> {
        let segmented = !message.fits_single_frame().expect("frame envelope");
        if !segmented {
            return vec![message.wire_frame(0, false).expect("legacy frame")];
        }
        (0..message.payload.len())
            .step_by(CONTROL_FRAGMENT_BYTES)
            .map(|offset| message.wire_frame(offset, true).expect("control fragment"))
            .collect()
    }

    fn decoded(frame: &Frame) -> Frame {
        let encoded = frame.to_wire_bytes().expect("canonical frame encoding");
        assert!(encoded.len() as u64 <= MAX_FRAME_SIZE);
        let mut bytes = BytesMut::from(encoded.as_slice());
        let mut codec = AtpFrameCodec::new();
        let result = codec
            .decode(&mut bytes)
            .expect("decode")
            .expect("whole frame");
        assert!(bytes.is_empty());
        result
    }

    fn set_record(frame: &mut Frame, total: usize, offset: usize) {
        frame.header.extensions.insert(
            CONTROL_FRAGMENT_EXTENSION,
            FragmentRecord { total, offset }.to_bytes().expect("record"),
        );
    }

    fn push_two(first: Frame, second: Frame) -> Result<Option<ControlMessage>, ControlError> {
        let mut assembly = ControlAssembly::new(first.frame_type(), true).expect("assembly");
        assert!(assembly.push(first)?.is_none());
        assembly.push(second)
    }

    #[test]
    fn control_negotiation_accepts_only_the_exact_profile_and_preserves_legacy_absence() {
        let mut hello = empty(FrameType::Handshake);
        let mut ack = empty(FrameType::HandshakeAck);
        assert!(!accept(&hello, &mut ack));
        assert!(!accepted(&ack).expect("legacy acknowledgement"));
        assert!(ack.header.extensions.is_empty());
        offer(&mut hello);
        assert!(accept(&hello, &mut ack));
        assert!(accepted(&ack).expect("supported acknowledgement"));
        for record in [
            vec![],
            vec![1],
            vec![1, 24],
            vec![2, 24, 18],
            vec![1, 25, 18],
            vec![1, 24, 17],
            vec![1, 24, 18, 0],
        ] {
            hello
                .header
                .extensions
                .insert(CONTROL_OFFER_EXTENSION, record.clone());
            let mut reply = empty(FrameType::HandshakeAck);
            assert!(!accept(&hello, &mut reply));
            assert!(reply.header.extensions.is_empty());
            reply
                .header
                .extensions
                .insert(CONTROL_ACCEPT_EXTENSION, record);
            assert!(matches!(accepted(&reply), Err(ControlError::Frame(_))));
        }
    }

    #[test]
    fn small_control_messages_keep_exact_legacy_wire_and_merkle_metadata() {
        let value = serde_json::json!({"files": 2, "paths": ["alpha", "quoted\"/beta"]});
        for kind in [
            FrameType::ObjectManifest,
            FrameType::ObjectRequest,
            FrameType::Proof,
        ] {
            let mut message = ControlMessage::new(kind, &value).expect("control message");
            let legacy = serde_json::to_vec(&value).expect("legacy payload");
            let mut legacy =
                Frame::new(ProtocolVersion::CURRENT, kind, legacy).expect("legacy message");
            merkle::attach_root_v2(&mut message.frame, &"ab".repeat(32)).expect("root");
            merkle::attach_root_v2(&mut legacy, &"ab".repeat(32)).expect("root");
            let frames = fragments(&message);
            assert_eq!(frames.len(), 1);
            assert_eq!(
                frames[0].to_wire_bytes().unwrap(),
                legacy.to_wire_bytes().unwrap()
            );
            for negotiated in [false, true] {
                let mut assembly = ControlAssembly::new(kind, negotiated).expect("assembly");
                let result = assembly
                    .push(decoded(&frames[0]))
                    .expect("valid frame")
                    .expect("complete legacy message");
                assert_eq!(result.parse::<serde_json::Value>().unwrap(), value);
                assert_eq!(result.frame.header.extensions, legacy.header.extensions);
                assert!(result.frame.payload.is_empty());
            }
        }
    }

    #[test]
    fn all_three_large_control_types_roundtrip_through_bounded_canonical_frames() {
        for kind in [
            FrameType::ObjectManifest,
            FrameType::ObjectRequest,
            FrameType::Proof,
        ] {
            let mut message = message(kind, MAX_FRAME_SIZE as usize + 19);
            merkle::attach_root_v2(&mut message.frame, &"cd".repeat(32)).expect("root");
            let frames = fragments(&message);
            assert_eq!(frames.len(), 5);
            let mut assembly = ControlAssembly::new(kind, true).expect("assembly");
            for (index, frame) in frames.iter().enumerate() {
                assert_eq!(frame.frame_type(), kind);
                let record = FragmentRecord::parse(
                    frame
                        .header
                        .extensions
                        .get(&CONTROL_FRAGMENT_EXTENSION)
                        .unwrap(),
                )
                .expect("fragment record");
                assert_eq!(record.offset, index * CONTROL_FRAGMENT_BYTES);
                assert_eq!(record.total, message.payload.len());
                assert_eq!(
                    frame
                        .header
                        .extensions
                        .get(&merkle::MERKLE_V2_ROOT_EXTENSION),
                    message
                        .frame
                        .header
                        .extensions
                        .get(&merkle::MERKLE_V2_ROOT_EXTENSION)
                );
                let received = assembly.push(decoded(frame)).expect("valid fragment");
                if index + 1 == frames.len() {
                    let received = received.expect("complete control message");
                    assert_eq!(received.payload, message.payload);
                    assert_eq!(
                        received.frame.header.extensions,
                        message.frame.header.extensions
                    );
                    assert!(received.frame.payload.is_empty());
                } else {
                    assert!(received.is_none(), "partial JSON must not escape");
                }
            }
        }
    }

    #[test]
    fn control_single_frame_boundary_accounts_for_actual_header_extensions() {
        let mut message = message(FrameType::Proof, MAX_FRAME_SIZE as usize - 2);
        let without_metadata = message.header(message.payload.len()).unwrap().encoded_len();
        message
            .payload
            .truncate(MAX_FRAME_SIZE as usize - without_metadata);
        assert!(message.fits_single_frame().unwrap());
        assert_eq!(
            message.wire_frame(0, false).unwrap().encoded_len() as u64,
            MAX_FRAME_SIZE
        );
        merkle::attach_root_v2(&mut message.frame, &"ef".repeat(32)).expect("root");
        assert!(!message.fits_single_frame().unwrap());
        assert!(fragments(&message).len() > 1);
    }

    #[test]
    fn control_json_admission_is_bounded_and_supports_the_exact_aggregate_ceiling() {
        let exact = message(FrameType::ObjectManifest, MAX_CONTROL_BYTES - 2);
        assert_eq!(exact.payload.len(), MAX_CONTROL_BYTES);
        assert!(exact.payload.capacity() <= MAX_CONTROL_BYTES);
        assert_eq!(fragments(&exact).len(), 64);
        assert!(matches!(
            ControlMessage::new(
                FrameType::ObjectManifest,
                &"x".repeat(MAX_CONTROL_BYTES - 1)
            ),
            Err(ControlError::Frame(_))
        ));
        assert!(matches!(
            ControlMessage::new(FrameType::ObjectData, &"not a control"),
            Err(ControlError::Frame(_))
        ));
        // Kinds that cannot be segmented stay within one frame.
        let one_frame = "x".repeat(MAX_FRAME_SIZE as usize - 1);
        assert!(matches!(
            bounded_json(FrameType::Handshake, &one_frame),
            Err(ControlError::Frame(_))
        ));
        assert!(bounded_json(FrameType::Proof, &one_frame).is_ok());
    }

    #[test]
    fn control_fragment_total_does_not_preallocate_unreceived_bytes() {
        let message = message(FrameType::ObjectManifest, MAX_CONTROL_BYTES - 2);
        let first = message.wire_frame(0, true).expect("first fragment");
        let mut assembly = ControlAssembly::new(FrameType::ObjectManifest, true).unwrap();
        assert!(assembly.push(first).unwrap().is_none());
        let pending = assembly.message.as_ref().unwrap();
        assert_eq!(pending.payload.len(), CONTROL_FRAGMENT_BYTES);
        assert_eq!(pending.payload.capacity(), CONTROL_FRAGMENT_BYTES);
    }

    #[test]
    fn control_fragments_reject_unsolicited_oversize_zero_and_malformed_records() {
        let message = message(FrameType::ObjectManifest, MAX_FRAME_SIZE as usize);
        let first = message.wire_frame(0, true).unwrap();
        let mut legacy = ControlAssembly::new(FrameType::ObjectManifest, false).unwrap();
        assert!(matches!(
            legacy.push(first.clone()),
            Err(ControlError::Frame(_))
        ));
        for record in [
            vec![],
            vec![1],
            vec![2, 0, 16, 0, 0, 0, 0, 0, 0],
            vec![1, 0, 16, 0, 0, 0, 0, 0, 0, 0],
            FragmentRecord {
                total: 0,
                offset: 0,
            }
            .to_bytes()
            .unwrap(),
            FragmentRecord {
                total: CONTROL_FRAGMENT_BYTES,
                offset: 0,
            }
            .to_bytes()
            .unwrap(),
            FragmentRecord {
                total: MAX_CONTROL_BYTES + 1,
                offset: 0,
            }
            .to_bytes()
            .unwrap(),
            FragmentRecord {
                total: MAX_CONTROL_BYTES,
                offset: MAX_CONTROL_BYTES,
            }
            .to_bytes()
            .unwrap(),
            FragmentRecord {
                total: MAX_CONTROL_BYTES,
                offset: u32::MAX as usize,
            }
            .to_bytes()
            .unwrap(),
        ] {
            let mut bad = first.clone();
            bad.header
                .extensions
                .insert(CONTROL_FRAGMENT_EXTENSION, record);
            let mut assembly = ControlAssembly::new(FrameType::ObjectManifest, true).unwrap();
            assert!(matches!(assembly.push(bad), Err(ControlError::Frame(_))));
            assert!(
                assembly.message.is_none(),
                "reject before assembly allocation"
            );
        }
    }

    #[test]
    fn control_fragments_reject_gaps_duplicates_reordering_changed_totals_and_metadata() {
        let mut message = message(FrameType::ObjectManifest, MAX_FRAME_SIZE as usize);
        merkle::attach_root_v2(&mut message.frame, &"12".repeat(32)).expect("root");
        let frames = fragments(&message);
        for wrong_offset in [
            0,
            1,
            CONTROL_FRAGMENT_BYTES - 1,
            CONTROL_FRAGMENT_BYTES + 1,
            CONTROL_FRAGMENT_BYTES * 2,
        ] {
            let mut bad = frames[1].clone();
            set_record(&mut bad, message.payload.len(), wrong_offset);
            assert!(push_two(frames[0].clone(), bad).is_err());
        }
        let mut changed_total = frames[1].clone();
        set_record(
            &mut changed_total,
            message.payload.len() + 1,
            CONTROL_FRAGMENT_BYTES,
        );
        assert!(push_two(frames[0].clone(), changed_total).is_err());
        let mut changed_root = frames[1].clone();
        merkle::attach_root_v2(&mut changed_root, &"34".repeat(32)).expect("changed root");
        assert!(push_two(frames[0].clone(), changed_root).is_err());
        let mut missing_root = frames[1].clone();
        missing_root
            .header
            .extensions
            .remove(&merkle::MERKLE_V2_ROOT_EXTENSION);
        assert!(push_two(frames[0].clone(), missing_root).is_err());
        let mut added_metadata = frames[1].clone();
        added_metadata.header.extensions.insert(0x1234, vec![1]);
        assert!(push_two(frames[0].clone(), added_metadata).is_err());
        let mut reordered = ControlAssembly::new(FrameType::ObjectManifest, true).unwrap();
        assert!(reordered.push(frames[1].clone()).is_err());
    }

    #[test]
    fn control_fragments_reject_interleaving_short_nonfinal_and_wrong_final_lengths() {
        let message = message(FrameType::Proof, MAX_FRAME_SIZE as usize);
        let frames = fragments(&message);
        for kind in [
            FrameType::ObjectData,
            FrameType::ObjectComplete,
            FrameType::Close,
            FrameType::ObjectRequest,
        ] {
            assert!(matches!(
                push_two(frames[0].clone(), empty(kind)),
                Err(ControlError::Unexpected { .. })
            ));
        }
        assert!(
            push_two(
                frames[0].clone(),
                self::message(FrameType::Proof, 3)
                    .wire_frame(0, false)
                    .unwrap(),
            )
            .is_err()
        );
        for len in [0, 1, CONTROL_FRAGMENT_BYTES - 1, CONTROL_FRAGMENT_BYTES + 1] {
            let mut bad = frames[1].clone();
            bad.payload.resize(len, b'x');
            let mut header = FrameHeader::new(bad.version(), bad.frame_type(), len as u64).unwrap();
            header.extensions = bad.header.extensions;
            bad.header = header;
            assert!(push_two(frames[0].clone(), bad).is_err());
        }
        let mut assembly = ControlAssembly::new(FrameType::Proof, true).unwrap();
        for frame in &frames[..frames.len() - 1] {
            assert!(assembly.push(frame.clone()).unwrap().is_none());
        }
        let mut final_frame = frames.last().unwrap().clone();
        final_frame.payload.push(b'x');
        let mut header = FrameHeader::new(
            final_frame.version(),
            final_frame.frame_type(),
            final_frame.payload.len() as u64,
        )
        .unwrap();
        header.extensions = final_frame.header.extensions;
        final_frame.header = header;
        assert!(assembly.push(final_frame).is_err());
    }

    /// A message as QUIC and RaptorQ hold it: one frame, larger than a wire frame.
    fn whole(kind: FrameType, size: usize) -> Frame {
        let json = bounded_json(kind, &"x".repeat(size)).expect("bounded JSON");
        let mut frame = Frame::new(ProtocolVersion::CURRENT, kind, json).expect("logical frame");
        merkle::attach_root_v2(&mut frame, &"56".repeat(32)).expect("root");
        frame
    }

    fn joining() -> ControlJoin {
        ControlJoin {
            negotiated: true,
            ..ControlJoin::default()
        }
    }

    #[test]
    fn a_large_frame_is_split_and_joined_to_the_same_frame() {
        for kind in [
            FrameType::ObjectManifest,
            FrameType::ObjectRequest,
            FrameType::ObjectComplete,
            FrameType::Proof,
        ] {
            let message = whole(kind, MAX_FRAME_SIZE as usize + 19);
            assert!(!fits_wire_frame(&message));
            assert!(message.to_wire_bytes().is_err(), "too large for the codec");
            let parts: Vec<_> = split(&message, true)
                .expect("negotiated")
                .collect::<Result<_, _>>()
                .expect("fragments");
            assert_eq!(parts.len(), 5);
            let mut join = joining();
            for part in &parts[..4] {
                assert!(join.push(decoded(part)).expect("fragment").is_none());
                assert!(join.is_open());
            }
            let joined = join.push(decoded(&parts[4])).expect("last fragment");
            assert_eq!(joined.expect("whole message"), message);
            assert!(!join.is_open());
            // The next message starts afresh.
            let small = whole(kind, 5);
            assert_eq!(join.push(small.clone()).expect("small"), Some(small));
        }
    }

    #[test]
    fn a_large_frame_needs_the_agreement_of_the_peer_and_a_kind_that_may_be_split() {
        let message = whole(FrameType::ObjectManifest, MAX_FRAME_SIZE as usize);
        let Err(ControlError::Frame(reason)) = split(&message, false).map(|_| ()) else {
            panic!("split without an agreement");
        };
        assert!(reason.contains("did not negotiate"), "{reason}");
        assert!(reason.ends_with("send fewer files at once"), "{reason}");
        let mut other = message.clone();
        other.header.frame_type = FrameType::ObjectData;
        assert!(split(&other, true).is_err());
        let first = split(&message, true).unwrap().next().unwrap().unwrap();
        assert!(ControlJoin::default().push(first).is_err(), "not agreed on");
        let too_large = Frame::new(
            ProtocolVersion::CURRENT,
            FrameType::ObjectManifest,
            vec![b'x'; MAX_CONTROL_BYTES + 1],
        );
        assert!(split(&too_large.unwrap(), true).is_err());
    }

    #[test]
    fn nothing_comes_between_two_fragments() {
        let message = whole(FrameType::ObjectManifest, MAX_FRAME_SIZE as usize);
        let parts: Vec<_> = split(&message, true).unwrap().map(Result::unwrap).collect();
        for kind in [
            FrameType::KeepAlive,
            FrameType::ObjectComplete,
            FrameType::Close,
            FrameType::ObjectManifest,
        ] {
            let mut join = joining();
            assert_eq!(join.push(empty(kind)).unwrap(), Some(empty(kind)));
            assert!(join.push(parts[0].clone()).unwrap().is_none());
            assert!(join.push(empty(kind)).is_err(), "{kind:?}");
        }
        let mut join = joining();
        assert!(join.push(parts[1].clone()).is_err(), "no first fragment");
        for kind in [FrameType::Handshake, FrameType::ObjectData] {
            let mut marked = parts[0].clone();
            marked.header.frame_type = kind;
            assert!(joining().push(marked).is_err(), "{kind:?} has no fragments");
        }
    }

    #[test]
    fn a_size_known_in_advance_is_held_against_the_limits_of_the_message() {
        let envelope = empty(FrameType::ObjectComplete);
        let header = envelope.encoded_len();
        let one_frame = (0..=8)
            .map(|more| MAX_FRAME_SIZE as usize - header - more)
            .find(|size| super::preflight(&envelope, *size, false).is_ok())
            .expect("a size that one frame has room for");
        let json = "x".repeat(one_frame - 2);
        let frame = json_frame(FrameType::ObjectComplete, &json).expect("a frame");
        assert_eq!(frame.encoded_len() as u64, MAX_FRAME_SIZE);
        let Err(ControlError::Frame(reason)) = super::preflight(&envelope, one_frame + 1, false)
        else {
            panic!("more than one frame, for a peer that takes one");
        };
        assert!(reason.contains("did not negotiate"), "{reason}");
        assert!(reason.ends_with("send fewer files at once"), "{reason}");
        super::preflight(&envelope, MAX_CONTROL_BYTES, true).expect("a peer that joins fragments");
        let Err(ControlError::Frame(reason)) =
            super::preflight(&envelope, MAX_CONTROL_BYTES + 1, true)
        else {
            panic!("more than a message may have");
        };
        assert!(reason.contains("control-message limit"), "{reason}");
    }

    #[test]
    fn only_a_kind_that_can_be_split_may_become_a_frame_larger_than_a_wire_frame() {
        let text = "x".repeat(MAX_FRAME_SIZE as usize);
        let manifest = json_frame(FrameType::ObjectManifest, &text).expect("logical frame");
        assert_eq!(manifest.payload().len(), text.len() + 2);
        assert!(!fits_wire_frame(&manifest));
        assert!(json_frame(FrameType::Handshake, &text).is_err());
        // The JSON alone would fit here, but not with the header of its frame.
        let edge = &text[..text.len() - 2];
        assert!(bounded_json(FrameType::Handshake, &edge).is_ok());
        let Err(ControlError::Frame(reason)) = json_frame(FrameType::Handshake, &edge) else {
            panic!("a handshake larger than one frame");
        };
        assert!(
            reason.contains("Handshake JSON frame encodes to"),
            "{reason}"
        );
        let small = json_frame(FrameType::Handshake, &"x").expect("small frame");
        assert_eq!(small.payload(), b"\"x\"");
    }

    #[test]
    fn the_counted_size_is_that_of_the_json() {
        for value in ["", "plain", "quoted\"/\u{1}\\", "\u{e9}\u{1f600}"] {
            let json = serde_json::to_vec(value).expect("JSON");
            assert_eq!(json_size(&value).expect("size"), json.len());
        }
    }

    #[derive(Serialize)]
    struct Receipt {
        committed: bool,
        paths: Vec<String>,
    }

    fn preflight(paths: &[String], envelope: &Frame, negotiated: bool) -> Result<(), ControlError> {
        let without_paths = Receipt {
            committed: true,
            paths: Vec::new(),
        };
        let paths = paths.iter().map(|path| Ok(PathBuf::from(path)));
        preflight_proof(&without_paths, paths, envelope, negotiated)
    }

    fn receipt(paths: &[String]) -> Frame {
        let receipt = Receipt {
            committed: true,
            paths: paths.to_vec(),
        };
        json_frame(FrameType::Proof, &receipt).expect("receipt")
    }

    #[test]
    fn the_preflight_counts_a_receipt_exactly_as_it_is_sent() {
        let mut envelope = empty(FrameType::Proof);
        merkle::attach_root_v2(&mut envelope, &"78".repeat(32)).expect("root");
        let with_root = |paths: &[String]| {
            let mut frame = receipt(paths);
            merkle::attach_root_v2(&mut frame, &"78".repeat(32)).expect("root");
            frame
        };
        let mut paths = vec![
            "/in/a \"b\"".to_string(),
            "/in/c".to_string(),
            String::new(),
        ];
        let missing = MAX_FRAME_SIZE as usize - with_root(&paths).encoded_len();
        // The longer payload also takes some bytes more for its length.
        let grown = |bytes: usize| vec![paths[0].clone(), paths[1].clone(), "p".repeat(bytes)];
        let mut last = missing;
        while !fits_wire_frame(&with_root(&grown(last))) {
            last -= 1;
        }
        paths = grown(last);
        assert_eq!(with_root(&paths).encoded_len() as u64, MAX_FRAME_SIZE);
        preflight(&paths, &envelope, false).expect("the largest receipt of one frame");
        paths[2].push('p');
        assert!(!fits_wire_frame(&with_root(&paths)));
        let Err(ControlError::Frame(reason)) = preflight(&paths, &envelope, false) else {
            panic!("a receipt larger than one frame, for a peer that takes one");
        };
        assert!(reason.contains("did not negotiate"), "{reason}");
        preflight(&paths, &envelope, true).expect("a peer that joins fragments");
    }

    #[test]
    fn the_preflight_stops_at_the_first_path_that_is_too_much() {
        let envelope = empty(FrameType::Proof);
        let path = "d".repeat(1024 * 1024);
        let mut read = 0;
        let endless = std::iter::repeat_with(|| {
            read += 1;
            Ok(PathBuf::from(&path))
        });
        let refused: Result<(), ControlError> = preflight_proof(&"", endless, &envelope, true);
        let Err(ControlError::Frame(reason)) = refused else {
            panic!("a receipt without an end");
        };
        assert!(reason.contains("destination paths exceed"), "{reason}");
        assert_eq!(read, MAX_CONTROL_BYTES / path.len());
        let failed = [Err(ControlError::Control("unsafe path".into()))];
        assert!(matches!(
            preflight_proof(&"", failed, &envelope, true),
            Err(ControlError::Control(_))
        ));
    }
}
