mod tests {
    use super::*;
    use crate::bytes::BytesMut;
    use crate::codec::Decoder;
    use crate::net::atp::protocol::codec::AtpFrameCodec;
    use crate::net::atp::transport_common::{codec, merkle, mirror};
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    #[derive(Default)]
    struct MemoryStream {
        incoming: Vec<u8>,
        read: usize,
        outgoing: Vec<u8>,
    }

    impl crate::io::AsyncRead for MemoryStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            buf: &mut crate::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let len = (this.incoming.len() - this.read)
                .min(buf.remaining())
                .min(8191);
            buf.put_slice(&this.incoming[this.read..this.read + len]);
            this.read += len;
            Poll::Ready(Ok(()))
        }
    }

    impl crate::io::AsyncWrite for MemoryStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let len = buf.len().min(8191);
            self.get_mut().outgoing.extend_from_slice(&buf[..len]);
            Poll::Ready(Ok(len))
        }

        fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory I/O must complete without parking"),
        }
    }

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

    fn push_two(first: Frame, second: Frame) -> Result<Option<ControlMessage>, TransportError> {
        let mut assembly = ControlAssembly::new(first.frame_type(), true).expect("assembly");
        assert!(assembly.push(first)?.is_none());
        assembly.push(second)
    }

    #[test]
    fn control_extensions_do_not_collide_with_existing_codec_or_merkle_records() {
        let mut seen = std::collections::BTreeSet::new();
        for id in codec::ASSIGNED_EXTENSION_IDS.into_iter().chain([
            merkle::MERKLE_V2_OFFER_EXTENSION,
            merkle::MERKLE_V2_ACCEPT_EXTENSION,
            merkle::MERKLE_V2_ROOT_EXTENSION,
            CONTROL_OFFER_EXTENSION,
            CONTROL_ACCEPT_EXTENSION,
            CONTROL_FRAGMENT_EXTENSION,
            KEEP_ALIVE_OFFER_EXTENSION,
            mirror::MIRROR_REQUEST_EXTENSION,
            mirror::MIRROR_ACCEPT_EXTENSION,
            mirror::MIRROR_PROOF_EXTENSION,
        ]) {
            assert!(seen.insert(id), "duplicate ATP extension {id}");
        }
    }

    #[test]
    fn keep_alives_follow_the_shorter_of_both_limits_and_need_a_known_offer() {
        let pause = |offered: Duration, own: Duration| {
            let mut hello = empty(FrameType::Handshake);
            offer_keep_alive(&mut hello, offered);
            keep_alive_pause(&hello, own)
        };
        let (short, long) = (Duration::from_secs(8), Duration::from_secs(360));
        assert_eq!(pause(short, long), Some(Duration::from_secs(2)));
        assert_eq!(pause(long, short), Some(Duration::from_secs(2)));
        assert_eq!(pause(Duration::MAX, long), Some(Duration::from_secs(90)));
        assert_eq!(pause(Duration::ZERO, long), Some(Duration::from_millis(10)));

        let mut hello = empty(FrameType::Handshake);
        assert_eq!(keep_alive_pause(&hello, long), None);
        for record in [
            vec![],
            vec![1, 0, 0, 200],
            vec![2, 0, 0, 200, 0],
            vec![1, 0, 0, 200, 0, 0],
        ] {
            hello
                .header
                .extensions
                .insert(KEEP_ALIVE_OFFER_EXTENSION, record.clone());
            assert_eq!(keep_alive_pause(&hello, long), None, "{record:?}");
        }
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
            assert!(matches!(accepted(&reply), Err(TransportError::Frame(_))));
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
            let mut legacy = super::super::json_frame(kind, &value).expect("legacy message");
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
            Err(TransportError::Frame(_))
        ));
        assert!(matches!(
            ControlMessage::new(FrameType::ObjectData, &"not a control"),
            Err(TransportError::Frame(_))
        ));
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
            Err(TransportError::Frame(_))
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
            assert!(matches!(assembly.push(bad), Err(TransportError::Frame(_))));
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
                Err(TransportError::Unexpected { .. })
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

    #[test]
    fn control_markers_are_rejected_on_every_nonsegmentable_stage() {
        for kind in [
            FrameType::Handshake,
            FrameType::HandshakeAck,
            FrameType::ObjectData,
            FrameType::ObjectComplete,
            FrameType::Close,
            FrameType::Error,
        ] {
            let mut frame = empty(kind);
            set_record(&mut frame, MAX_FRAME_SIZE as usize + 1, 0);
            for negotiated in [false, true] {
                assert!(validate_frame_marker(&frame, negotiated).is_err());
            }
            // Marker validation also lives on raw recv, not just recv_control.
            let stream = MemoryStream {
                incoming: frame.to_wire_bytes().unwrap(),
                ..MemoryStream::default()
            };
            let mut transport = FrameTransport::new(stream);
            transport.control_segments = true;
            assert!(matches!(
                ready(transport.recv()),
                Err(TransportError::Frame(_))
            ));
        }
    }

    #[test]
    fn control_transport_roundtrips_partial_reads_and_writes_and_refuses_legacy_before_write() {
        for kind in [
            FrameType::ObjectManifest,
            FrameType::ObjectRequest,
            FrameType::Proof,
        ] {
            let original = message(kind, MAX_FRAME_SIZE as usize + 79);
            let mut legacy = FrameTransport::new(MemoryStream::default());
            assert!(matches!(
                ready(legacy.send_control(&original)),
                Err(TransportError::Frame(_))
            ));
            assert!(
                legacy.stream.outgoing.is_empty(),
                "legacy refusal precedes manifest bytes"
            );

            let mut sender = FrameTransport::new(MemoryStream::default());
            sender.control_segments = true;
            ready(sender.send_control(&original)).expect("negotiated control send");
            let stream = MemoryStream {
                incoming: sender.stream.outgoing,
                ..MemoryStream::default()
            };
            let mut receiver = FrameTransport::new(stream);
            receiver.control_segments = true;
            let received = ready(receiver.recv_control(kind)).expect("reassembled control");
            assert_eq!(received.payload, original.payload);
            assert_eq!(
                received.parse::<String>().unwrap().len(),
                MAX_FRAME_SIZE as usize + 79
            );
        }
    }

    #[test]
    fn control_transport_truncated_series_and_truncated_final_wire_frame_fail_closed() {
        let original = message(FrameType::Proof, MAX_FRAME_SIZE as usize);
        let parts = fragments(&original);
        let full_wire: Vec<u8> = parts
            .iter()
            .flat_map(|frame| frame.to_wire_bytes().unwrap())
            .collect();
        for wire in [
            parts[0].to_wire_bytes().unwrap(),
            full_wire[..full_wire.len() - 1].to_vec(),
        ] {
            let stream = MemoryStream {
                incoming: wire,
                ..MemoryStream::default()
            };
            let mut receiver = FrameTransport::new(stream);
            receiver.control_segments = true;
            assert!(matches!(
                ready(receiver.recv_control(FrameType::Proof)),
                Err(TransportError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        }
    }
}
