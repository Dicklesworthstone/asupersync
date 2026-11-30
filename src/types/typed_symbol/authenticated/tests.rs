use super::super::{
    DeserializationError, Deserializer, SerializationError, SerializationFormat, Serializer,
};
use super::*;
use crate::config::EncodingConfig;
use crate::security::{AuthKey, AuthenticationTag};
use crate::transport::error::SinkError;
use crate::transport::sink::CollectingSink;
use crate::transport::stream::VecStream;
use crate::types::{Symbol, SymbolId, SymbolKind};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

fn encoding_config() -> EncodingConfig {
    EncodingConfig {
        symbol_size: 64,
        max_block_size: 128,
        repair_overhead: 1.5,
        encoding_parallelism: 1,
        decoding_parallelism: 1,
    }
}

fn decoding_config(verify_auth: bool) -> DecodingConfig {
    DecodingConfig {
        symbol_size: 64,
        max_block_size: 128,
        repair_overhead: 1.5,
        min_overhead: 0,
        max_buffered_symbols: 8192,
        block_timeout: std::time::Duration::from_secs(1),
        verify_auth,
    }
}

fn security() -> SecurityContext {
    SecurityContext::new(AuthKey::from_seed(42))
}

fn ok<T: Debug, E: Debug>(outcome: Outcome<T, E>) -> T {
    match outcome {
        Outcome::Ok(value) => value,
        other => panic!("expected success, got {other:?}"),
    }
}

fn cancelled<T: Debug, E: Debug>(outcome: Outcome<T, E>, expected: &CancelReason) {
    match outcome {
        Outcome::Cancelled(reason) => assert_eq!(&reason, expected),
        other => panic!("expected exact cancellation, got {other:?}"),
    }
}

fn complete<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut task = Context::from_waker(Waker::noop());
    for _ in 0..256 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut task) {
            return value;
        }
    }
    panic!("ready transport did not complete within its cooperative polls");
}

#[test]
fn authenticated_typed_batch_and_transport_roundtrip_preserve_raw_auth_config() {
    let owner = Cx::for_testing();
    let key = security();
    let value = vec![23_u8; 240];
    for verify_auth in [false, true] {
        let mut encoder =
            TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
        let symbols =
            ok(encoder.encode_authenticated(&owner, &key, ObjectId::new_for_test(201), &value));
        assert!(symbols.len() > 1);
        assert!(symbols.iter().all(AuthenticatedSymbol::is_verified));
        // Rebuild the wire wrappers: a receiver cannot inherit local verification.
        let received = symbols
            .iter()
            .map(|symbol| AuthenticatedSymbol::from_parts(symbol.symbol().clone(), *symbol.tag()))
            .collect::<Vec<_>>();
        let mut decoder = TypedDecoder::<Vec<u8>>::with_config(
            decoding_config(verify_auth),
            SerializationFormat::Bincode,
        );
        assert_eq!(
            ok(decoder.decode_authenticated(&owner, &key, received)),
            value
        );
        assert_eq!(decoder.config.verify_auth, verify_auth);

        let mut sink = CollectingSink::new();
        let count = ok(complete(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(202),
            &value,
            &mut sink,
        )));
        assert_eq!(count, sink.symbols().len());
        let mut stream = VecStream::new(sink.into_symbols());
        assert_eq!(
            ok(complete(decoder.decode_from_authenticated_stream(
                &owner,
                &key,
                &mut stream,
            ))),
            value
        );
        assert_eq!(decoder.config.verify_auth, verify_auth);
    }
}

struct CancelCodec {
    owner: Cx,
    reason: CancelReason,
    calls: Arc<AtomicUsize>,
}

impl Serializer<()> for CancelCodec {
    fn serialize(
        &self,
        _value: &(),
        _format: SerializationFormat,
    ) -> Result<Vec<u8>, SerializationError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.owner.cancel_with_reason(self.reason.clone());
        Ok(Vec::new())
    }
}

impl Deserializer<()> for CancelCodec {
    fn deserialize(
        &self,
        bytes: &[u8],
        _format: SerializationFormat,
    ) -> Result<(), DeserializationError> {
        assert!(bytes.is_empty());
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.owner.cancel_with_reason(self.reason.clone());
        Ok(())
    }
}

#[test]
fn authenticated_typed_cancellation_precedes_callbacks_and_preserves_callback_reason() {
    let key = security();
    let reason = CancelReason::user("typed owner stopped")
        .with_cause(CancelReason::user("original application cause"));
    for pre_cancelled in [false, true] {
        let owner = Cx::for_testing();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut encoder = TypedEncoder::with_serializer(
            encoding_config(),
            SerializationFormat::Bincode,
            CancelCodec {
                owner: owner.clone(),
                reason: reason.clone(),
                calls: Arc::clone(&calls),
            },
        );
        if pre_cancelled {
            owner.cancel_with_reason(reason.clone());
        }
        cancelled(
            encoder.encode_authenticated(&owner, &key, ObjectId::new_for_test(203), &()),
            &reason,
        );
        assert_eq!(calls.load(Ordering::SeqCst), usize::from(!pre_cancelled));
    }

    let owner = Cx::for_testing();
    let mut encoder = TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
    let symbols = ok(encoder.encode_authenticated(&owner, &key, ObjectId::new_for_test(204), &()));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut decoder = TypedDecoder::with_deserializer(
        decoding_config(true),
        SerializationFormat::Bincode,
        CancelCodec {
            owner: owner.clone(),
            reason: reason.clone(),
            calls: Arc::clone(&calls),
        },
    );
    cancelled(decoder.decode_authenticated(&owner, &key, symbols), &reason);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let next_calls = AtomicUsize::new(0);
    let never_read = std::iter::from_fn(|| {
        next_calls.fetch_add(1, Ordering::SeqCst);
        None
    });
    cancelled(
        decoder.decode_authenticated(&owner, &key, never_read),
        &reason,
    );
    assert_eq!(next_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn authenticated_typed_iterator_eof_cancellation_prevents_deserialization() {
    let owner = Cx::for_testing();
    let key = security();
    let reason = CancelReason::user("iterator ended after cancellation");
    let mut encoder = TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
    let mut symbols =
        ok(encoder.encode_authenticated(&owner, &key, ObjectId::new_for_test(205), &()))
            .into_iter();
    let input = std::iter::from_fn(|| match symbols.next() {
        Some(symbol) => Some(symbol),
        None => {
            owner.cancel_with_reason(reason.clone());
            None
        }
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let mut decoder = TypedDecoder::with_deserializer(
        decoding_config(true),
        SerializationFormat::Bincode,
        CancelCodec {
            owner: owner.clone(),
            reason: CancelReason::user("deserializer must not run"),
            calls: Arc::clone(&calls),
        },
    );
    cancelled(decoder.decode_authenticated(&owner, &key, input), &reason);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn authenticated_typed_operations_respect_cancellation_masks() {
    let owner = Cx::for_testing();
    let key = security();
    owner.cancel_with_reason(CancelReason::user("masked request"));
    owner.masked(|| {
        let mut encoder =
            TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
        let symbols =
            ok(encoder.encode_authenticated(&owner, &key, ObjectId::new_for_test(206), &77_u64));
        let mut decoder =
            TypedDecoder::<u64>::with_config(decoding_config(true), SerializationFormat::Bincode);
        assert_eq!(
            ok(decoder.decode_authenticated(&owner, &key, symbols)),
            77_u64
        );
    });
    assert!(owner.checkpoint().is_err());
}

struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct ParkedStream;

impl SymbolStream for ParkedStream {
    fn poll_next(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
    ) -> Poll<Option<Result<AuthenticatedSymbol, StreamError>>> {
        Poll::Pending
    }
}

struct ParkedSink;

impl SymbolSink for ParkedSink {
    fn poll_ready(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Pending
    }

    fn poll_send(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        _symbol: AuthenticatedSymbol,
    ) -> Poll<Result<(), SinkError>> {
        panic!("a parked sink must not be sent a symbol")
    }

    fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn authenticated_typed_idle_transport_wakes_on_owner_cancel_and_releases_registration() {
    let key = security();
    let reason = CancelReason::user("idle typed transport cancellation")
        .with_cause(CancelReason::user("retain attribution"));
    for cancel in [false, true] {
        let owner = Cx::for_testing();
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let baseline = Arc::strong_count(&wakes);
        let mut task = Context::from_waker(&waker);
        let mut decoder =
            TypedDecoder::<u64>::with_config(decoding_config(true), SerializationFormat::Bincode);
        let mut stream = ParkedStream;
        let mut receive =
            Box::pin(decoder.decode_from_authenticated_stream(&owner, &key, &mut stream));
        assert!(receive.as_mut().poll(&mut task).is_pending());
        assert!(Arc::strong_count(&wakes) > baseline);
        if cancel {
            owner.cancel_with_reason(reason.clone());
            assert!(wakes.0.load(Ordering::SeqCst) > 0);
            match receive.as_mut().poll(&mut task) {
                Poll::Ready(outcome) => cancelled(outcome, &reason),
                Poll::Pending => panic!("owner cancellation must wake idle receive"),
            }
        }
        drop(receive);
        assert_eq!(Arc::strong_count(&wakes), baseline);

        let owner = Cx::for_testing();
        let mut encoder =
            TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
        let mut sink = ParkedSink;
        let mut send = Box::pin(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(207),
            &(),
            &mut sink,
        ));
        assert!(send.as_mut().poll(&mut task).is_pending());
        assert!(Arc::strong_count(&wakes) > baseline);
        if cancel {
            let previous = wakes.0.load(Ordering::SeqCst);
            owner.cancel_with_reason(reason.clone());
            assert!(wakes.0.load(Ordering::SeqCst) > previous);
            match send.as_mut().poll(&mut task) {
                Poll::Ready(outcome) => cancelled(outcome, &reason),
                Poll::Pending => panic!("owner cancellation must wake idle send"),
            }
        }
        drop(send);
        assert_eq!(Arc::strong_count(&wakes), baseline);
    }
}

struct CancellingReadySink {
    owner: Cx,
    reason: CancelReason,
    sends: usize,
}

impl SymbolSink for CancellingReadySink {
    fn poll_ready(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        self.owner.cancel_with_reason(self.reason.clone());
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        mut self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        _symbol: AuthenticatedSymbol,
    ) -> Poll<Result<(), SinkError>> {
        self.sends += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn authenticated_typed_sink_uses_explicit_owner_and_checks_readiness_cancellation() {
    let ambient = Cx::for_testing();
    ambient.cancel_with_reason(CancelReason::user("unrelated ambient task"));
    let _ambient = Cx::set_current(Some(ambient));
    let owner = Cx::for_testing();
    let key = security();
    let mut encoder = TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
    let mut sink = CollectingSink::new();
    assert_eq!(
        ok(complete(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(208),
            &(),
            &mut sink,
        ))),
        1
    );
    assert_eq!(sink.symbols().len(), 1);

    let reason = CancelReason::user("readiness cancelled before publication");
    let mut sink = CancellingReadySink {
        owner: owner.clone(),
        reason: reason.clone(),
        sends: 0,
    };
    cancelled(
        complete(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(209),
            &(),
            &mut sink,
        )),
        &reason,
    );
    assert_eq!(sink.sends, 0);
}

struct RepeatedSymbolStream {
    symbol: AuthenticatedSymbol,
    reads: Arc<AtomicUsize>,
}

impl SymbolStream for RepeatedSymbolStream {
    fn poll_next(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
    ) -> Poll<Option<Result<AuthenticatedSymbol, StreamError>>> {
        let previous = self.reads.fetch_add(1, Ordering::SeqCst);
        assert!(previous < 128, "decoder did not yield for duplicate input");
        Poll::Ready(Some(Ok(self.symbol.clone())))
    }
}

#[test]
fn authenticated_typed_ready_stream_and_sink_yield_without_losing_accepted_prefix() {
    let owner = Cx::for_testing();
    let key = security();
    let mut encoder = TypedEncoder::with_config(encoding_config(), SerializationFormat::Bincode);
    let symbols = ok(encoder.encode_authenticated(
        &owner,
        &key,
        ObjectId::new_for_test(210),
        &vec![1_u8; 100],
    ));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut stream = RepeatedSymbolStream {
        symbol: symbols[0].clone(),
        reads: Arc::clone(&reads),
    };
    let mut decoder =
        TypedDecoder::<Vec<u8>>::with_config(decoding_config(true), SerializationFormat::Bincode);
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut task = Context::from_waker(&waker);
    let mut receive = Box::pin(decoder.decode_from_authenticated_stream(&owner, &key, &mut stream));
    assert!(receive.as_mut().poll(&mut task).is_pending());
    assert!(reads.load(Ordering::SeqCst) <= COOPERATIVE_SYMBOL_BUDGET);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    let reason = CancelReason::user("stop repeated symbols");
    owner.cancel_with_reason(reason.clone());
    match receive.as_mut().poll(&mut task) {
        Poll::Ready(outcome) => cancelled(outcome, &reason),
        Poll::Pending => panic!("cancelled decoder must stop after yielding"),
    }
    drop(receive);

    let owner = Cx::for_testing();
    let value = vec![2_u8; 5000];
    let mut sink = CollectingSink::new();
    let mut send = Box::pin(encoder.encode_to_authenticated_sink(
        &owner,
        &key,
        ObjectId::new_for_test(211),
        &value,
        &mut sink,
    ));
    assert!(send.as_mut().poll(&mut task).is_pending());
    drop(send);
    assert_eq!(sink.symbols().len(), COOPERATIVE_SYMBOL_BUDGET);
    assert!(sink.symbols().iter().all(AuthenticatedSymbol::is_verified));
}

#[test]
fn authenticated_decode_reverifies_the_complete_outer_symbol() {
    let cx = Cx::for_testing();
    let security = security();
    let object_id = ObjectId::new(41, 1);
    let mut encoder =
        TypedEncoder::<Vec<u8>>::with_config(encoding_config(), SerializationFormat::Bincode);
    let authenticated = ok(encoder.encode_authenticated(&cx, &security, object_id, &vec![7; 100]));
    let first = authenticated[0].clone();
    assert!(first.is_verified());

    let other_security = SecurityContext::new(AuthKey::from_seed(43));
    let mut decoder =
        TypedDecoder::<Vec<u8>>::with_config(decoding_config(false), SerializationFormat::Bincode);
    assert!(matches!(
        decoder.decode_authenticated(&cx, &other_security, [first.clone()]),
        Outcome::Err(DecodingError::AuthenticationFailed { .. })
    ));

    let raw = first.symbol();
    let mut invalid_header = raw.data().to_vec();
    invalid_header[0] ^= 1;
    let mut invalid_payload = raw.data().to_vec();
    invalid_payload[super::super::TYPED_SYMBOL_HEADER_LEN] ^= 1;
    let mut invalid_geometry = raw.data().to_vec();
    invalid_geometry[23..27].copy_from_slice(&u32::MAX.to_le_bytes());
    let mutations = [
        (
            "object identity",
            Symbol::new(
                SymbolId::new(ObjectId::new(41, 2), raw.sbn(), raw.esi()),
                raw.data().to_vec(),
                raw.kind(),
            ),
        ),
        (
            "block identity",
            Symbol::new(
                SymbolId::new(object_id, raw.sbn().wrapping_add(1), raw.esi()),
                raw.data().to_vec(),
                raw.kind(),
            ),
        ),
        (
            "encoding symbol identity",
            Symbol::new(
                SymbolId::new(object_id, raw.sbn(), raw.esi().wrapping_add(1)),
                raw.data().to_vec(),
                raw.kind(),
            ),
        ),
        (
            "symbol kind",
            Symbol::new(
                raw.id(),
                raw.data().to_vec(),
                match raw.kind() {
                    SymbolKind::Source => SymbolKind::Repair,
                    SymbolKind::Repair => SymbolKind::Source,
                },
            ),
        ),
        (
            "typed header",
            Symbol::new(raw.id(), invalid_header, raw.kind()),
        ),
        (
            "encoded payload",
            Symbol::new(raw.id(), invalid_payload, raw.kind()),
        ),
        (
            "declared payload length",
            Symbol::new(raw.id(), invalid_geometry, raw.kind()),
        ),
    ];
    for (field, mutated) in mutations {
        let received = AuthenticatedSymbol::from_parts(mutated, *first.tag());
        let mut decoder = TypedDecoder::<Vec<u8>>::with_config(
            decoding_config(false),
            SerializationFormat::Bincode,
        );
        let result = decoder.decode_authenticated(&cx, &security, [received]);
        assert!(
            matches!(
                &result,
                Outcome::Err(DecodingError::AuthenticationFailed { .. })
            ),
            "changing {field} must fail authentication before typed parsing: {result:?}"
        );
    }

    let mut oversized_data = raw.data().to_vec();
    oversized_data.push(0);
    let oversized = AuthenticatedSymbol::from_parts(
        Symbol::new(raw.id(), oversized_data, raw.kind()),
        *first.tag(),
    );
    assert!(matches!(
        decoder.decode_authenticated(&cx, &security, [oversized]),
        Outcome::Err(DecodingError::SymbolSizeMismatch {
            expected: 64,
            actual: 65,
        })
    ));
}

#[test]
fn authenticated_typed_apis_reject_non_strict_contexts() {
    let cx = Cx::for_testing();
    let strict = security();
    let mut encoder =
        TypedEncoder::<Vec<u8>>::with_config(encoding_config(), SerializationFormat::Bincode);
    let value = vec![9; 100];
    let object_id = ObjectId::new(42, 1);
    let signed = ok(encoder.encode_authenticated(&cx, &strict, object_id, &value));
    assert!(signed[0].is_verified());

    for mode in [AuthMode::Permissive, AuthMode::Disabled] {
        let relaxed = SecurityContext::from_config(AuthKey::from_seed(42), mode);
        assert!(matches!(
            encoder.encode_authenticated(&cx, &relaxed, object_id, &value),
            Outcome::Err(EncodingError::InvalidConfig { .. })
        ));
        let mut decoder = TypedDecoder::<Vec<u8>>::with_config(
            decoding_config(false),
            SerializationFormat::Bincode,
        );
        assert!(matches!(
            decoder.decode_authenticated(&cx, &relaxed, signed.clone()),
            Outcome::Err(DecodingError::InconsistentMetadata { details, .. })
                if details == STRICT_CONTEXT_REQUIRED
        ));
    }
}

#[test]
fn authenticated_empty_payload_requires_a_tag_and_preserves_raw_auth_policy() {
    let cx = Cx::for_testing();
    let security = security();
    let object_id = ObjectId::new(43, 1);
    let mut encoder =
        TypedEncoder::<()>::with_config(encoding_config(), SerializationFormat::Bincode);
    let raw = encoder.encode(object_id, &()).expect("encode empty value");
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].payload_len(), 0);
    let signed = ok(encoder.encode_authenticated(&cx, &security, object_id, &()));
    assert_eq!(signed.len(), 1);
    let mut decoder =
        TypedDecoder::<()>::with_config(decoding_config(true), SerializationFormat::Bincode);
    ok(decoder.decode_authenticated(&cx, &security, signed.clone()));
    assert!(matches!(
        decoder.decode(raw),
        Err(DecodingError::AuthenticationFailed { .. })
    ));

    let unsigned =
        AuthenticatedSymbol::from_parts(signed[0].symbol().clone(), AuthenticationTag::zero());
    assert!(matches!(
        decoder.decode_authenticated(&cx, &security, [unsigned]),
        Outcome::Err(DecodingError::AuthenticationFailed { .. })
    ));
    assert!(matches!(
        decoder.decode_authenticated(&cx, &security, [signed[0].clone(), signed[0].clone()]),
        Outcome::Err(DecodingError::InconsistentMetadata { details, .. })
            if details == "empty typed payload must contain exactly one symbol"
    ));
}

#[test]
fn authenticated_decode_keeps_object_identity_and_header_fixed() {
    let cx = Cx::for_testing();
    let security = security();
    let object_id = ObjectId::new(44, 1);
    let mut encoder =
        TypedEncoder::<Vec<u8>>::with_config(encoding_config(), SerializationFormat::Bincode);
    let signed = ok(encoder.encode_authenticated(&cx, &security, object_id, &vec![5; 100]));
    assert!(signed.len() > 1);
    let first = signed[0].clone();
    let raw = first.symbol();
    let other_object = security.sign_symbol(&Symbol::new(
        SymbolId::new(ObjectId::new(44, 2), raw.sbn(), raw.esi()),
        raw.data().to_vec(),
        raw.kind(),
    ));
    let mut decoder =
        TypedDecoder::<Vec<u8>>::with_config(decoding_config(true), SerializationFormat::Bincode);
    assert!(matches!(
        decoder.decode_authenticated(&cx, &security, [first.clone(), other_object]),
        Outcome::Err(DecodingError::InconsistentMetadata { details, .. })
            if details == "typed symbol object identity mismatch"
    ));

    let mut empty_data = raw.data().to_vec();
    empty_data[23..27].copy_from_slice(&0_u32.to_le_bytes());
    empty_data[super::super::TYPED_SYMBOL_HEADER_LEN..].fill(0);
    let conflicting_empty = security.sign_symbol(&Symbol::new(
        SymbolId::new(object_id, 0, 0),
        empty_data,
        SymbolKind::Source,
    ));
    let mut stream = VecStream::new(vec![first.clone(), conflicting_empty.clone()]);
    assert!(matches!(
        complete(decoder.decode_from_authenticated_stream(&cx, &security, &mut stream)),
        Outcome::Err(DecodingError::InconsistentMetadata { details, .. })
            if details == "typed symbol header mismatch"
    ));
    assert!(matches!(
        decoder.decode_authenticated(&cx, &security, [first, conflicting_empty]),
        Outcome::Err(DecodingError::InconsistentMetadata { details, .. })
            if details == "typed symbol header mismatch"
    ));
}

struct CancelOnAcceptedSendSink {
    owner: Cx,
    reason: CancelReason,
    accepted: Vec<AuthenticatedSymbol>,
}

impl SymbolSink for CancelOnAcceptedSendSink {
    fn poll_ready(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        mut self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        symbol: AuthenticatedSymbol,
    ) -> Poll<Result<(), SinkError>> {
        self.accepted.push(symbol);
        self.owner.cancel_with_reason(self.reason.clone());
        Poll::Ready(Ok(()))
    }

    fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn authenticated_typed_send_acceptance_wins_only_for_the_completed_object() {
    let key = security();
    let reason = CancelReason::user("sink cancelled after accepting a symbol")
        .with_cause(CancelReason::user("retain accepted-prefix attribution"));

    let owner = Cx::for_testing();
    let mut encoder =
        TypedEncoder::<()>::with_config(encoding_config(), SerializationFormat::Bincode);
    let mut sink = CancelOnAcceptedSendSink {
        owner: owner.clone(),
        reason: reason.clone(),
        accepted: Vec::new(),
    };
    // The empty object has one symbol. Its acceptance completes the transfer,
    // even when the sink requests cancellation in the same ready poll.
    assert_eq!(
        ok(complete(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(220),
            &(),
            &mut sink,
        ))),
        1
    );
    assert_eq!(sink.accepted.len(), 1);
    assert!(sink.accepted[0].is_verified());
    assert_eq!(owner.cancel_reason().as_ref(), Some(&reason));

    let owner = Cx::for_testing();
    let value = vec![17_u8; 100];
    let mut encoder =
        TypedEncoder::<Vec<u8>>::with_config(encoding_config(), SerializationFormat::Bincode);
    let mut sink = CancelOnAcceptedSendSink {
        owner: owner.clone(),
        reason: reason.clone(),
        accepted: Vec::new(),
    };
    // Once an accepted prefix leaves more symbols to send, the next checkpoint
    // reports the exact cancellation without publishing another symbol.
    cancelled(
        complete(encoder.encode_to_authenticated_sink(
            &owner,
            &key,
            ObjectId::new_for_test(221),
            &value,
            &mut sink,
        )),
        &reason,
    );
    assert_eq!(sink.accepted.len(), 1);
    assert!(sink.accepted[0].is_verified());
}
