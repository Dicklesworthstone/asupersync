use super::super::{source_stream_compressed_frame, source_stream_data_frame};
use super::*;

fn accepted() -> CodecAccept {
    let offer = codec::local_offer(codec::CompressionMode::Zstd, 1024).unwrap();
    let mut local = codec::local_decode_capability(1024);
    local.decode_slots = MAX_SLOTS;
    codec::negotiate(&local, &offer).unwrap()
}

fn chunk(accept: &CodecAccept, index: u32, offset: u64, byte: u8) -> Frame {
    let (record, wire) = codec::compress_chunk(accept, &[byte; 1024]).unwrap();
    source_stream_compressed_frame(index, offset, record, &wire).unwrap()
}

#[test]
fn buffered_decodes_respect_slots_entry_end_and_wire_order() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let accept = accepted();
        let mut codec = AtpFrameCodec::new();
        let mut pending = BytesMut::new();
        for n in 1_u8..5 {
            pending.extend_from_slice(
                &chunk(&accept, 0, u64::from(n) * 1024, n)
                    .to_wire_bytes()
                    .unwrap(),
            );
        }
        let next_entry = chunk(&accept, 1, 0, 99).to_wire_bytes().unwrap();
        pending.extend_from_slice(&next_entry);
        let mut batch = Batch::default();
        batch.fill(
            &cx,
            chunk(&accept, 0, 0, 0),
            &mut codec,
            &mut pending,
            &accept,
            0,
            0,
            5120,
        );
        assert_eq!(batch.0.len(), 4);
        let mut scratch = Vec::new();
        for n in 0_u8..5 {
            let offset = u64::from(n) * 1024;
            if batch.is_empty() {
                let frame = codec.decode(&mut pending).unwrap().unwrap();
                batch.fill(
                    &cx,
                    frame,
                    &mut codec,
                    &mut pending,
                    &accept,
                    0,
                    offset,
                    5120 - offset,
                );
            }
            let mut slot = batch.pop().unwrap();
            assert!(matches!(&slot, Slot::Running(_)));
            let bytes = slot
                .bytes(&cx, &accept, 0, offset, 5120 - offset, &mut scratch)
                .await
                .unwrap();
            assert_eq!(bytes, [n; 1024]);
        }
        assert!(batch.is_empty());
        assert_eq!(&pending[..], next_entry);
    }));
}

#[test]
fn partial_following_frame_returns_first_chunk_and_resumes_at_exact_byte() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let accept = accepted();
        let mut codec = AtpFrameCodec::new();
        let raw_wire = source_stream_data_frame(0, 1024, b"tail")
            .unwrap()
            .to_wire_bytes()
            .unwrap();
        let mut pending = BytesMut::new();
        pending.extend_from_slice(&raw_wire[..raw_wire.len() - 1]);
        let mut batch = Batch::default();
        batch.fill(
            &cx,
            chunk(&accept, 0, 0, 7),
            &mut codec,
            &mut pending,
            &accept,
            0,
            0,
            1028,
        );
        let mut scratch = Vec::new();
        let mut first = batch.pop().unwrap();
        assert_eq!(
            first
                .bytes(&cx, &accept, 0, 0, 1028, &mut scratch)
                .await
                .unwrap(),
            [7; 1024]
        );
        assert!(batch.is_empty());
        pending.extend_from_slice(&raw_wire[raw_wire.len() - 1..]);
        let frame = codec.decode(&mut pending).unwrap().unwrap();
        batch.fill(&cx, frame, &mut codec, &mut pending, &accept, 0, 1024, 4);
        let mut tail = batch.pop().unwrap();
        assert!(matches!(&tail, Slot::Inline(_)));
        assert_eq!(
            tail.bytes(&cx, &accept, 0, 1024, 4, &mut scratch)
                .await
                .unwrap(),
            b"tail"
        );
    }));
}

#[test]
fn invalid_geometry_stays_out_of_workers_and_preserves_earlier_results() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let accept = accepted();
        let mut scratch = Vec::new();
        for (index, offset, remaining) in [(0, 0, 2048), (1, 1024, 2048), (0, 1024, 1100)] {
            let mut batch = Batch::default();
            let mut frames = AtpFrameCodec::new();
            let mut pending = BytesMut::new();
            pending.extend_from_slice(&chunk(&accept, index, offset, 2).to_wire_bytes().unwrap());
            batch.fill(
                &cx,
                chunk(&accept, 0, 0, 1),
                &mut frames,
                &mut pending,
                &accept,
                0,
                0,
                remaining,
            );
            let mut first = batch.pop().unwrap();
            assert_eq!(
                first
                    .bytes(&cx, &accept, 0, 0, remaining, &mut scratch)
                    .await
                    .unwrap(),
                [1; 1024]
            );
            let mut refused = batch.pop().unwrap();
            assert!(matches!(&refused, Slot::Inline(_)));
            assert!(
                refused
                    .bytes(&cx, &accept, 0, 1024, remaining - 1024, &mut scratch)
                    .await
                    .is_err()
            );
        }
    }));
}

#[test]
fn a_cancelled_wait_cannot_expose_a_running_decode() {
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async {
        let cx = Cx::current().unwrap();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let job = cx
            .spawn_blocking_drained(move |_| {
                let _ = gate.recv();
                Ok(vec![9])
            })
            .unwrap();
        let mut slot = Slot::Running(job);
        let mut scratch = vec![17];
        let caller = Cx::for_testing();
        caller.cancel_with_reason(crate::types::CancelReason::user("stop QUIC source decode"));
        let accept = accepted();
        let result =
            futures_lite::future::poll_once(slot.bytes(&caller, &accept, 0, 0, 1, &mut scratch))
                .await;
        drop(release);
        assert!(matches!(result, Some(Err(QuicTransportError::Cancelled))));
        assert_eq!(scratch, [17]);
    }));
}
