//! Fixed-width parser boundaries; native mTLS journeys are in atp_resume_service.
use super::*;

fn request() -> Request {
    Request {
        correlation: [7; 32],
        nonce: [9; 32],
    }
}

fn frame(kind: FrameType, payload: Vec<u8>) -> Frame {
    Frame::new(ProtocolVersion::V0, kind, payload).unwrap()
}

fn report() -> ResumeStatusReport {
    let prefix = LiveStreamPrefix {
        stream_nonce: [9; 32],
        epochs: 3,
        bytes: 19,
        chain: [2; 32],
    };
    ResumeStatusReport {
        stream_nonce: [9; 32],
        state: ResumeStatusState::Idle,
        snapshot: Some(ResumeSessionSnapshot {
            prefix: Some(prefix.clone()),
            completed: Some(LiveStreamReceipt {
                prefix,
                source_sha256: [3; 32],
            }),
            attempts: 4,
            sink_written_bytes: 19,
            failed: false,
        }),
    }
}

#[test]
fn query_codec_binds_exact_nonce_correlation_version_and_size() {
    let request = request();
    let encoded = encode_request(&request);
    let decoded = decode_request(&frame(FrameType::Handshake, encoded.clone())).unwrap();
    assert_eq!(decoded.nonce, request.nonce);
    assert_eq!(decoded.correlation, request.correlation);
    for length in 0..encoded.len() {
        assert!(
            decode_request(&frame(FrameType::Handshake, encoded[..length].to_vec())).is_err()
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_request(&frame(FrameType::Handshake, trailing)).is_err());
    assert!(decode_request(&frame(FrameType::HandshakeAck, encoded.clone())).is_err());
    let mut version = frame(FrameType::Handshake, encoded.clone());
    version.header.version = ProtocolVersion(1);
    assert!(decode_request(&version).is_err());
    let mut extensions = frame(FrameType::Handshake, encoded);
    extensions.header.extensions.insert(1, vec![]);
    assert!(decode_request(&extensions).is_err());

    let report = report();
    let encoded = encode_response(&request, Some(&report));
    assert_eq!(encoded.len(), 217);
    let wire = frame(FrameType::HandshakeAck, encoded.clone());
    assert!(wire.to_wire_bytes().unwrap().len() < MAX_STATUS_FRAME_BYTES);
    let decoded = decode_response(&wire, &request).unwrap();
    assert_eq!(decoded.state, ResumeStatusState::Idle);
    assert_eq!(decoded.stream_nonce, request.nonce);
    let snapshot = decoded.snapshot.unwrap();
    let expected = report.snapshot.unwrap();
    assert_eq!(snapshot.prefix, expected.prefix);
    assert_eq!(snapshot.completed, expected.completed);
    assert_eq!(snapshot.attempts, expected.attempts);
    assert_eq!(snapshot.sink_written_bytes, expected.sink_written_bytes);
    assert_eq!(snapshot.failed, expected.failed);
    for length in 0..encoded.len() {
        assert!(
            decode_response(
                &frame(FrameType::HandshakeAck, encoded[..length].to_vec()),
                &request,
            )
            .is_err()
        );
    }
    for offset in [0, 8, 40] {
        let mut wrong = encoded.clone();
        wrong[offset] ^= 1;
        assert!(decode_response(&frame(FrameType::HandshakeAck, wrong), &request).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_response(&frame(FrameType::HandshakeAck, trailing), &request).is_err());
}

#[test]
fn query_codec_refuses_invalid_discriminants_and_denial_metadata() {
    let request = request();
    let mut unknown = report();
    unknown.state = ResumeStatusState::Unknown;
    unknown.snapshot = None;
    let encoded = encode_response(&request, Some(&unknown));
    assert_eq!(encoded.len(), 74);
    assert!(
        decode_response(&frame(FrameType::HandshakeAck, encoded.clone()), &request)
            .unwrap()
            .snapshot
            .is_none()
    );
    for (offset, value) in [(72, 5), (73, 2), (73, 1)] {
        let mut broken = encoded.clone();
        broken[offset] = value;
        assert!(decode_response(&frame(FrameType::HandshakeAck, broken), &request).is_err());
    }
    let denied = encode_response(&request, None);
    assert_eq!(denied.len(), 74);
    assert!(matches!(
        decode_response(&frame(FrameType::HandshakeAck, denied.clone()), &request),
        Err(ResumeStatusError::Denied)
    ));
    let mut invalid = denied;
    invalid[73] = 1;
    assert!(matches!(
        decode_response(&frame(FrameType::HandshakeAck, invalid), &request),
        Err(ResumeStatusError::Protocol(_))
    ));
    let full = encode_response(&request, Some(&report()));
    for offset in [86, 87, 136] {
        let mut broken = full.clone();
        broken[offset] = 2;
        assert!(decode_response(&frame(FrameType::HandshakeAck, broken), &request).is_err());
    }
}
