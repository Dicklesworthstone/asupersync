use super::*;
use crate::net::atp::protocol::frames::ProtocolVersion;

fn entry(size: u64) -> ManifestEntry {
    ManifestEntry {
        index: 0,
        rel_path: String::from("stream.bin"),
        size,
        sha256_hex: String::new(),
        metadata: None,
        members: Vec::new(),
    }
}

#[test]
fn buffered_chunks_decode_in_bounded_wire_order_before_completion() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (_peer, stream) = crate::io::duplex(1024);
        let mut transport = FrameTransport::new(stream);
        let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
        let accept = codec::negotiate(&transport.decode, &offer).unwrap();
        assert_eq!(accept.decode_slots, MAX_DECODE_SLOTS);
        transport.chunk_codec = Some(accept);

        let entries = [entry(5 * 1024)];
        let mut states = [StagedEntryReceive::new("unused".into())];
        for byte in 0_u8..5 {
            let (record, encoded) = codec::compress_chunk(&accept, &[byte; 1024]).unwrap();
            let frame =
                super::super::compressed_data_frame(0, u64::from(byte) * 1024, record, &encoded)
                    .unwrap();
            transport
                .rbuf
                .extend_from_slice(&frame.to_wire_bytes().unwrap());
        }
        let complete =
            Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectComplete, vec![]).unwrap();
        transport
            .rbuf
            .extend_from_slice(&complete.to_wire_bytes().unwrap());
        let trailing = [0xff; 3];
        transport.rbuf.extend_from_slice(&trailing);
        let mut queue = DecodeQueue::default();
        for byte in 0_u8..5 {
            let (frame, raw) = queue
                .next(
                    &cx,
                    &mut transport,
                    &entries,
                    &states,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            assert_eq!(parse_data_frame(&frame).unwrap().1, u64::from(byte) * 1024);
            assert_eq!(raw.unwrap(), [byte; 1024]);
            if byte == 0 {
                assert_eq!(queue.slots.len(), usize::from(MAX_DECODE_SLOTS) - 1);
                assert!(
                    queue
                        .slots
                        .iter()
                        .all(|slot| matches!(slot, Slot::Decoding(..)))
                );
            }
            states[0].bytes_written += 1024;
        }
        let (end, raw) = queue
            .next(
                &cx,
                &mut transport,
                &entries,
                &states,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(end.frame_type(), FrameType::ObjectComplete);
        assert!(raw.is_none());
        assert_eq!(&transport.rbuf[..], trailing);
    }));
}

#[test]
fn incomplete_next_frame_does_not_delay_staging_or_lose_the_partial_payload() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (_peer, stream) = crate::io::duplex(1024);
        let mut transport = FrameTransport::new(stream);
        let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
        let accept = codec::negotiate(&transport.decode, &offer).unwrap();
        transport.chunk_codec = Some(accept);
        let entries = [entry(2048)];
        let mut states = [StagedEntryReceive::new("unused".into())];
        let mut queue = DecodeQueue::default();
        let (record, encoded) = codec::compress_chunk(&accept, &[1; 1024]).unwrap();
        let first = super::super::compressed_data_frame(0, 0, record, &encoded).unwrap();
        let second = super::super::compressed_data_frame(0, 1024, record, &encoded)
            .unwrap()
            .to_wire_bytes()
            .unwrap();
        let last = second.len() - 1;
        transport
            .rbuf
            .extend_from_slice(&first.to_wire_bytes().unwrap());
        transport.rbuf.extend_from_slice(&second[..last]);
        let (_, bytes) = queue
            .next(
                &cx,
                &mut transport,
                &entries,
                &states,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(bytes.unwrap(), [1; 1024]);
        assert!(queue.slots.is_empty());
        states[0].bytes_written = 1024;
        transport.rbuf.extend_from_slice(&second[last..]);
        let (frame, bytes) = queue
            .next(
                &cx,
                &mut transport,
                &entries,
                &states,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(parse_data_frame(&frame).unwrap().1, 1024);
        assert_eq!(bytes.unwrap(), [1; 1024]);
    }));
}

#[test]
fn caller_cancellation_interrupts_a_pending_decode_join() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let job = cx
            .spawn_blocking_drained(move |_| {
                let _ = gate.recv();
                Ok(Vec::new())
            })
            .unwrap();
        let frame = Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectData, vec![]).unwrap();
        let mut queue = DecodeQueue::default();
        queue.slots.push_back(Slot::Decoding(Arc::new(frame), job));
        let caller = Cx::for_testing();
        caller.cancel_with_reason(crate::types::CancelReason::user("stop waiting for decode"));
        let (_peer, stream) = crate::io::duplex(1024);
        let mut transport = FrameTransport::new(stream);
        let outcome = futures_lite::future::poll_once(queue.next(
            &caller,
            &mut transport,
            &[],
            &[],
            Duration::from_secs(5),
        ))
        .await;
        drop(release);
        assert!(matches!(outcome, Some(Err(TransportError::Cancelled))));
    }));
}

#[test]
fn ahead_of_order_and_oversized_chunks_do_not_reach_workers() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
        let accept = codec::negotiate(&codec::local_decode_capability(1024), &offer).unwrap();
        let (record, encoded) = codec::compress_chunk(&accept, &[0; 1024]).unwrap();
        let entries = [entry(1024)];
        let states = [StagedEntryReceive::new("unused".into())];
        for (offset, mut next) in [(1, None), (0, Some((0, 1024))), (1024, Some((0, 1024)))] {
            let frame = super::super::compressed_data_frame(0, offset, record, &encoded).unwrap();
            let mut queue = DecodeQueue::default();
            assert!(!queue.enqueue(&cx, frame, accept, &entries, &states, &mut next));
            assert!(matches!(queue.slots.pop_front(), Some(Slot::Wire(Ok(_)))));
        }
        let mut queue = DecodeQueue::default();
        let valid = super::super::compressed_data_frame(0, 0, record, &encoded).unwrap();
        assert!(queue.enqueue(&cx, valid, accept, &entries, &states, &mut None));
        let Slot::Decoding(_, mut job) = queue.slots.pop_front().unwrap() else {
            panic!("a valid chunk should reach the pool")
        };
        assert_eq!(job.join().await.unwrap().unwrap(), [0; 1024]);
    }));
}

#[test]
fn delta_chunks_decode_in_bounded_wire_order_across_entries_and_gaps() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let chunks = [
            (2_u32, 4096_u64, 1024_usize, 1_u8),
            (0, 8192, 512, 2),
            (2, 0, 257, 3),
            (1, 16384, 1024, 4),
            (0, 0, 768, 5),
            (1, 1024, 128, 6),
        ];
        let requested: BTreeMap<_, _> = chunks
            .iter()
            .map(|&(index, offset, len, _)| ((index, offset), len as u64))
            .collect();
        for advertised_slots in [1, 2, MAX_DECODE_SLOTS, u8::MAX] {
            let (_peer, stream) = crate::io::duplex(1024);
            let mut transport = FrameTransport::new(stream);
            let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
            let mut accept = codec::negotiate(&transport.decode, &offer).unwrap();
            accept.decode_slots = advertised_slots;
            transport.chunk_codec = Some(accept);
            for &(index, offset, len, byte) in &chunks {
                let (record, encoded) = codec::compress_chunk(&accept, &vec![byte; len]).unwrap();
                let frame =
                    super::super::compressed_data_frame(index, offset, record, &encoded).unwrap();
                transport
                    .rbuf
                    .extend_from_slice(&frame.to_wire_bytes().unwrap());
            }
            let complete =
                Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectComplete, vec![]).unwrap();
            transport
                .rbuf
                .extend_from_slice(&complete.to_wire_bytes().unwrap());
            let trailing = [0xff; 3];
            transport.rbuf.extend_from_slice(&trailing);

            let depth = usize::from(advertised_slots.min(MAX_DECODE_SLOTS));
            let mut queue = DecodeQueue::default();
            for (position, &(index, offset, len, byte)) in chunks.iter().enumerate() {
                let (frame, raw) = queue
                    .next_delta(&cx, &mut transport, &requested, Duration::from_secs(5))
                    .await
                    .unwrap();
                let (received_index, received_offset, _) = parse_data_frame(&frame).unwrap();
                assert_eq!((received_index, received_offset), (index, offset));
                assert_eq!(raw.unwrap(), vec![byte; len]);
                assert!(queue.slots.len() < depth);
                if position == 0 {
                    assert_eq!(queue.slots.len(), depth - 1);
                    assert!(
                        queue
                            .slots
                            .iter()
                            .all(|slot| matches!(slot, Slot::Decoding(..)))
                    );
                }
            }
            let (end, raw) = queue
                .next_delta(&cx, &mut transport, &requested, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(end.frame_type(), FrameType::ObjectComplete);
            assert!(raw.is_none());
            assert!(queue.slots.is_empty());
            assert_eq!(&transport.rbuf[..], trailing);
        }
    }));
}

#[test]
fn delta_partial_frame_does_not_delay_or_consume_the_previous_chunk() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (_peer, stream) = crate::io::duplex(1024);
        let mut transport = FrameTransport::new(stream);
        let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
        let accept = codec::negotiate(&transport.decode, &offer).unwrap();
        transport.chunk_codec = Some(accept);
        let requested = BTreeMap::from([((3, 8192), 1024), ((0, 64), 512)]);
        let (record, encoded) = codec::compress_chunk(&accept, &[1; 1024]).unwrap();
        let first = super::super::compressed_data_frame(3, 8192, record, &encoded).unwrap();
        let (record, encoded) = codec::compress_chunk(&accept, &[2; 512]).unwrap();
        let second = super::super::compressed_data_frame(0, 64, record, &encoded)
            .unwrap()
            .to_wire_bytes()
            .unwrap();
        let last = second.len() - 1;
        transport
            .rbuf
            .extend_from_slice(&first.to_wire_bytes().unwrap());
        transport.rbuf.extend_from_slice(&second[..last]);
        let mut queue = DecodeQueue::default();
        let (frame, raw) = queue
            .next_delta(&cx, &mut transport, &requested, Duration::from_secs(5))
            .await
            .unwrap();
        let (index, offset, _) = parse_data_frame(&frame).unwrap();
        assert_eq!((index, offset), (3, 8192));
        assert_eq!(raw.unwrap(), [1; 1024]);
        assert!(queue.slots.is_empty());

        transport.rbuf.extend_from_slice(&second[last..]);
        let (frame, raw) = queue
            .next_delta(&cx, &mut transport, &requested, Duration::from_secs(5))
            .await
            .unwrap();
        let (index, offset, _) = parse_data_frame(&frame).unwrap();
        assert_eq!((index, offset), (0, 64));
        assert_eq!(raw.unwrap(), [2; 512]);
    }));
}

#[test]
fn delta_cancellation_interrupts_a_wait_without_consuming_the_queued_frame() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let job = cx
            .spawn_blocking_drained(move |_| {
                let _ = gate.recv();
                Ok(vec![7; 1024])
            })
            .unwrap();
        let frame = Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectData, vec![]).unwrap();
        let mut queue = DecodeQueue::default();
        queue.slots.push_back(Slot::Decoding(Arc::new(frame), job));
        let caller = Cx::for_testing();
        let (_peer, stream) = crate::io::duplex(1024);
        let mut transport = FrameTransport::new(stream);
        let requested = BTreeMap::from([((0, 8192), 1024)]);
        let mut waiting = Box::pin(queue.next_delta(
            &caller,
            &mut transport,
            &requested,
            Duration::from_secs(5),
        ));
        assert!(
            futures_lite::future::poll_once(waiting.as_mut())
                .await
                .is_none()
        );
        caller.cancel_with_reason(crate::types::CancelReason::user("stop waiting for delta"));
        let outcome = futures_lite::future::poll_once(waiting.as_mut()).await;
        drop(waiting);
        drop(release);
        assert!(matches!(outcome, Some(Err(TransportError::Cancelled))));
        assert_eq!(queue.slots.len(), 1);
        assert!(matches!(queue.slots.front(), Some(Slot::Decoding(..))));
    }));
}

#[test]
fn delta_unrequested_and_out_of_bounds_records_never_reach_decode_workers() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
        let accept = codec::negotiate(&codec::local_decode_capability(1024), &offer).unwrap();
        let requested = BTreeMap::from([((0, 64), 512), ((7, 4096), 1024), ((9, 0), 2048)]);
        let (small_record, small_encoded) = codec::compress_chunk(&accept, &[3; 512]).unwrap();
        let (large_record, large_encoded) = codec::compress_chunk(&accept, &[4; 1024]).unwrap();
        let cases = [
            ("unknown entry", 8, 64, small_record, small_encoded.clone()),
            ("unknown offset", 0, 65, small_record, small_encoded.clone()),
            ("larger than this location", 0, 64, large_record, large_encoded),
            (
                "shorter than this location",
                7,
                4096,
                small_record,
                small_encoded.clone(),
            ),
            (
                "request larger than the negotiated limit",
                9,
                0,
                codec::ChunkCodec::new(codec::WireCodec::Zstd, 2048),
                small_encoded.clone(),
            ),
            (
                "encoded payload exceeds the limit",
                0,
                64,
                small_record,
                vec![0; 1025],
            ),
        ];
        for (label, index, offset, record, encoded) in cases {
            let frame =
                super::super::compressed_data_frame(index, offset, record, &encoded).unwrap();
            let mut queue = DecodeQueue::default();
            assert!(!queue.enqueue_delta(&cx, frame, accept, &requested), "{label}");
            assert!(
                matches!(queue.slots.pop_front(), Some(Slot::Wire(Ok(_)))),
                "{label} must remain on the ordered validation path"
            );
        }
        let frame = super::super::compressed_data_frame(0, 64, small_record, &small_encoded).unwrap();
        let mut queue = DecodeQueue::default();
        assert!(queue.enqueue_delta(&cx, frame, accept, &requested));
        let Slot::Decoding(_, mut job) = queue.slots.pop_front().unwrap() else {
            panic!("a requested chunk within its exact bound should reach the pool")
        };
        assert_eq!(job.join().await.unwrap().unwrap(), [3; 512]);
    }));
}
