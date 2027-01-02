mod tests {
    use super::*;
    use crate::net::atp::protocol::frames::MAX_FRAME_SIZE;
    use crate::net::atp::transport_common::control::{
        CONTROL_ACCEPT_EXTENSION, CONTROL_OFFER_EXTENSION,
    };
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
            let mut record = vec![1];
            record.extend_from_slice(&(MAX_FRAME_SIZE as u32 + 1).to_be_bytes());
            record.extend_from_slice(&0u32.to_be_bytes());
            frame
                .header
                .extensions
                .insert(CONTROL_FRAGMENT_EXTENSION, record);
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
            assert_eq!(received.payload_len(), original.payload_len());
            let text = "x".repeat(MAX_FRAME_SIZE as usize + 79);
            let arrived = received.parse::<String>().unwrap();
            // Not `assert_eq!`, which would print 1 MiB twice.
            assert!(arrived == text, "{kind:?} changed on the way");
        }
    }

    #[test]
    fn control_transport_truncated_series_and_truncated_final_wire_frame_fail_closed() {
        let original = message(FrameType::Proof, MAX_FRAME_SIZE as usize);
        let parts: Vec<Vec<u8>> = (0..original.payload_len())
            .step_by(CONTROL_FRAGMENT_BYTES)
            .map(|offset| original.wire_frame(offset, true).unwrap())
            .map(|frame| frame.to_wire_bytes().unwrap())
            .collect();
        let full_wire = parts.concat();
        for wire in [parts[0].clone(), full_wire[..full_wire.len() - 1].to_vec()] {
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
