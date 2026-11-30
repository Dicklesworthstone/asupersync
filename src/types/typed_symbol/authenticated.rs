//! Explicitly authenticated typed-symbol transport.

use super::{
    TypedDecoder, TypedEncoder, TypedHeader, TypedSymbol, feed_typed_symbol, inner_config,
    inner_symbol_size, object_params_for_payload, validate_empty_typed_symbol, validate_header,
};
use crate::channel::OwnedCancelRegistration;
use crate::cx::Cx;
use crate::decoding::{DecodingConfig, DecodingError, DecodingPipeline};
use crate::encoding::EncodingError;
use crate::security::{AuthMode, AuthenticatedSymbol, SecurityContext};
use crate::transport::error::StreamError;
use crate::transport::{SymbolSink, SymbolStream, SymbolStreamExt};
use crate::types::{CancelReason, ObjectId, Outcome};
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

const STRICT_CONTEXT_REQUIRED: &str =
    "authenticated typed symbols require a strict security context";
const COOPERATIVE_SYMBOL_BUDGET: usize = 64;

fn cancellation(cx: &Cx) -> Option<CancelReason> {
    cx.checkpoint().err().map(|_| {
        cx.cancel_reason()
            .unwrap_or_else(CancelReason::parent_cancelled)
    })
}

impl<T: 'static> TypedEncoder<T> {
    /// Encodes and authenticates each complete typed symbol with explicit authority.
    ///
    /// The tag covers the object and symbol identities, kind, typed header and
    /// encoded payload. Only a strict security context is accepted. Cancellation
    /// is checked before application serialization, after synchronous encoding
    /// finishes, and between symbol signatures. This method performs no transport
    /// operation.
    pub fn encode_authenticated(
        &mut self,
        cx: &Cx,
        security: &SecurityContext,
        object_id: ObjectId,
        value: &T,
    ) -> Outcome<Vec<AuthenticatedSymbol>, EncodingError> {
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        if security.mode() != AuthMode::Strict {
            return Outcome::Err(EncodingError::InvalidConfig {
                reason: STRICT_CONTEXT_REQUIRED.to_owned(),
            });
        }
        let encoded = self.encode(object_id, value);
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        let symbols = match encoded {
            Ok(symbols) => symbols,
            Err(error) => return Outcome::Err(error),
        };
        let mut authenticated = Vec::with_capacity(symbols.len());
        for typed in symbols {
            if let Some(reason) = cancellation(cx) {
                return Outcome::Cancelled(reason);
            }
            let symbol = typed.into_symbol();
            let tag = security.sign_symbol_tag(&symbol);
            authenticated.push(AuthenticatedSymbol::new_verified(symbol, tag));
        }
        Outcome::Ok(authenticated)
    }

    /// Encodes authenticated symbols and sends them with caller cancellation.
    ///
    /// Each successful send transfers one symbol to the sink. Cancellation,
    /// transport failure or dropping this future may leave an accepted prefix;
    /// this convenience operation is not a resumable transfer. It does not flush
    /// the sink or certify remote delivery. An idle sink is woken by cancellation
    /// of `cx`, and dropping this future removes its cancellation registration.
    /// A successful accepting poll wins a simultaneous cancellation request;
    /// accepting the final symbol can therefore return success in that race.
    pub async fn encode_to_authenticated_sink<S: SymbolSink + Unpin>(
        &mut self,
        cx: &Cx,
        security: &SecurityContext,
        object_id: ObjectId,
        value: &T,
        sink: &mut S,
    ) -> Outcome<usize, EncodingError>
    where
        T: Send + Sync,
    {
        let symbols = match self.encode_authenticated(cx, security, object_id, value) {
            Outcome::Ok(symbols) => symbols,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        let mut count = 0_usize;
        for symbol in symbols {
            if count > 0 && count.is_multiple_of(COOPERATIVE_SYMBOL_BUDGET) {
                crate::runtime::yield_now().await;
            }
            let mut registration = OwnedCancelRegistration::new(cx.clone());
            let sent = poll_fn(|task| {
                if let Some(reason) = cancellation(cx) {
                    return Poll::Ready(Outcome::Cancelled(reason));
                }
                let sent = match Pin::new(&mut *sink).poll_ready(task) {
                    Poll::Ready(Ok(())) => {
                        if let Some(reason) = cancellation(cx) {
                            return Poll::Ready(Outcome::Cancelled(reason));
                        }
                        // The sink contract requires Pending to leave this
                        // argument unaccepted. Keep the original for a retry.
                        Pin::new(&mut *sink).poll_send(task, symbol.clone())
                    }
                    other => other,
                };
                match sent {
                    Poll::Ready(Ok(())) => Poll::Ready(Outcome::Ok(())),
                    Poll::Ready(Err(error)) => {
                        Poll::Ready(Outcome::Err(EncodingError::ComputationFailed {
                            details: error.to_string(),
                        }))
                    }
                    Poll::Pending => {
                        registration.refresh(task.waker());
                        if let Some(reason) = cancellation(cx) {
                            Poll::Ready(Outcome::Cancelled(reason))
                        } else {
                            Poll::Pending
                        }
                    }
                }
            })
            .await;
            drop(registration);
            match sent {
                Outcome::Ok(()) => count += 1,
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        Outcome::Ok(count)
    }
}

impl<T: 'static> TypedDecoder<T> {
    /// Verifies and decodes one typed object using explicit key authority.
    ///
    /// Every supplied symbol is verified under `security`, including symbols
    /// already marked verified by another context. The complete outer symbol is
    /// authenticated before its typed header is parsed or its geometry is used.
    /// A strict security context is required even when this decoder's legacy
    /// `verify_auth` configuration is false. Raw decoding APIs are unchanged.
    ///
    /// Input is consumed incrementally through the bounded decoding pipeline;
    /// the iterator is never collected. All symbols must have the same header
    /// and object identity. Cancellation is checked before iterator callbacks,
    /// between symbols, and before and after application deserialization.
    pub fn decode_authenticated<I>(
        &mut self,
        cx: &Cx,
        security: &SecurityContext,
        symbols: I,
    ) -> Outcome<T, DecodingError>
    where
        I: IntoIterator<Item = AuthenticatedSymbol>,
    {
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        let mut state = match AuthenticatedDecodeState::new(
            security,
            &self.config,
            self.format,
            self.version,
        ) {
            Ok(state) => state,
            Err(error) => return Outcome::Err(error),
        };
        let mut symbols = symbols.into_iter();
        loop {
            if let Some(reason) = cancellation(cx) {
                return Outcome::Cancelled(reason);
            }
            let Some(symbol) = symbols.next() else {
                break;
            };
            if let Some(reason) = cancellation(cx) {
                return Outcome::Cancelled(reason);
            }
            if let Err(error) = state.feed::<T>(symbol) {
                return Outcome::Err(error);
            }
        }
        self.finish_authenticated(cx, state)
    }

    /// Receives and verifies one typed object without waiting for stream EOF.
    ///
    /// Uses the same strict outer-symbol authentication and bounded reconstruction
    /// as [`Self::decode_authenticated`]. An idle receive is woken by cancellation
    /// of `cx`. Cancellation or dropping this future discards partial decoding
    /// state; symbols already yielded by the stream remain consumed. Keep a
    /// separate transport session when application-level resumption is required.
    pub async fn decode_from_authenticated_stream<S: SymbolStream + Unpin>(
        &mut self,
        cx: &Cx,
        security: &SecurityContext,
        stream: &mut S,
    ) -> Outcome<T, DecodingError> {
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        let mut state = match AuthenticatedDecodeState::new(
            security,
            &self.config,
            self.format,
            self.version,
        ) {
            Ok(state) => state,
            Err(error) => return Outcome::Err(error),
        };
        let mut since_yield = 0;
        loop {
            let symbol = match stream.next_with_cancel(cx).await {
                Ok(Some(symbol)) => symbol,
                Ok(None) => break,
                Err(StreamError::Cancelled) => {
                    return Outcome::Cancelled(
                        cx.cancel_reason()
                            .unwrap_or_else(CancelReason::parent_cancelled),
                    );
                }
                Err(error) => {
                    return Outcome::Err(DecodingError::InconsistentMetadata {
                        sbn: 0,
                        details: error.to_string(),
                    });
                }
            };
            if let Some(reason) = cancellation(cx) {
                return Outcome::Cancelled(reason);
            }
            if let Err(error) = state.feed::<T>(symbol) {
                return Outcome::Err(error);
            }
            if state.is_complete() {
                return self.finish_authenticated(cx, state);
            }
            since_yield += 1;
            if since_yield == COOPERATIVE_SYMBOL_BUDGET {
                since_yield = 0;
                crate::runtime::yield_now().await;
            }
        }
        self.finish_authenticated(cx, state)
    }

    fn finish_authenticated(
        &self,
        cx: &Cx,
        state: AuthenticatedDecodeState<'_>,
    ) -> Outcome<T, DecodingError> {
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        let (payload, header) = match state.finish() {
            Ok(decoded) => decoded,
            Err(error) => return Outcome::Err(error),
        };
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        let decoded = self.deserialize_payload(&payload, header);
        if let Some(reason) = cancellation(cx) {
            return Outcome::Cancelled(reason);
        }
        match decoded {
            Ok(value) => Outcome::Ok(value),
            Err(error) => Outcome::Err(error),
        }
    }
}

// This state is private to the authenticated entry points. Its only feed method
// verifies the complete outer symbol before stripping the typed header. The
// inner pipeline performs erasure reconstruction only: the original MAC cannot
// authenticate different, header-stripped bytes. No outer tag or verified bit is
// transplanted onto those bytes, and the caller's DecodingConfig is not changed.
struct AuthenticatedDecodeState<'a> {
    security: &'a SecurityContext,
    config: DecodingConfig,
    symbol_size: u16,
    format: super::SerializationFormat,
    version: u16,
    header: Option<TypedHeader>,
    object_id: Option<ObjectId>,
    pipeline: Option<DecodingPipeline>,
}

impl<'a> AuthenticatedDecodeState<'a> {
    fn new(
        security: &'a SecurityContext,
        config: &DecodingConfig,
        format: super::SerializationFormat,
        version: u16,
    ) -> Result<Self, DecodingError> {
        if security.mode() != AuthMode::Strict {
            return Err(DecodingError::InconsistentMetadata {
                sbn: 0,
                details: STRICT_CONTEXT_REQUIRED.to_owned(),
            });
        }
        let inner_size = inner_symbol_size(config.symbol_size).map_err(|reason| {
            DecodingError::InconsistentMetadata {
                sbn: 0,
                details: reason,
            }
        })?;
        let mut reconstruction = inner_config(config, inner_size);
        reconstruction.verify_auth = false;
        Ok(Self {
            security,
            config: reconstruction,
            symbol_size: config.symbol_size,
            format,
            version,
            header: None,
            object_id: None,
            pipeline: None,
        })
    }

    fn feed<T: 'static>(
        &mut self,
        mut authenticated: AuthenticatedSymbol,
    ) -> Result<(), DecodingError> {
        // This bound comes from trusted configuration and needs no header parse.
        // Refuse oversize input before spending HMAC work on attacker-sized data.
        if authenticated.symbol().len() != usize::from(self.symbol_size) {
            return Err(DecodingError::SymbolSizeMismatch {
                expected: self.symbol_size,
                actual: authenticated.symbol().len(),
            });
        }
        if self
            .security
            .verify_authenticated_symbol(&mut authenticated)
            .is_err()
            || !authenticated.is_verified()
        {
            return Err(DecodingError::AuthenticationFailed {
                symbol_id: authenticated.symbol().id(),
            });
        }
        let typed = TypedSymbol::<T>::try_from_symbol_with_version(
            authenticated.into_symbol(),
            self.version,
        )
        .map_err(|error| DecodingError::InconsistentMetadata {
            sbn: 0,
            details: error.to_string(),
        })?;
        let current = validate_header::<T>(&typed, self.format, self.version)?;
        if self.header.is_some_and(|expected| expected != current) {
            return Err(DecodingError::InconsistentMetadata {
                sbn: typed.symbol().sbn(),
                details: "typed symbol header mismatch".to_owned(),
            });
        }
        let object_id = typed.symbol().object_id();
        if self.object_id.is_some_and(|expected| expected != object_id) {
            return Err(DecodingError::InconsistentMetadata {
                sbn: typed.symbol().sbn(),
                details: "typed symbol object identity mismatch".to_owned(),
            });
        }
        if current.payload_len == 0 {
            if self.header.is_some() {
                return Err(DecodingError::InconsistentMetadata {
                    sbn: typed.symbol().sbn(),
                    details: "empty typed payload must contain exactly one symbol".to_owned(),
                });
            }
            validate_empty_typed_symbol(&typed, self.config.symbol_size)?;
            self.header = Some(current);
            self.object_id = Some(object_id);
            return Ok(());
        }
        if self.pipeline.is_none() {
            let mut pipeline = DecodingPipeline::new(self.config.clone());
            pipeline.set_object_params(object_params_for_payload(
                object_id,
                u64::from(current.payload_len),
                self.config.symbol_size,
                self.config.max_block_size,
            ))?;
            self.pipeline = Some(pipeline);
            self.header = Some(current);
            self.object_id = Some(object_id);
        }
        let pipeline =
            self.pipeline
                .as_mut()
                .ok_or_else(|| DecodingError::InconsistentMetadata {
                    sbn: typed.symbol().sbn(),
                    details: "authenticated typed pipeline missing".to_owned(),
                })?;
        feed_typed_symbol(pipeline, typed, self.config.symbol_size)
    }

    fn is_complete(&self) -> bool {
        self.header.is_some_and(|header| header.payload_len == 0)
            || self
                .pipeline
                .as_ref()
                .is_some_and(DecodingPipeline::is_complete)
    }

    fn finish(self) -> Result<(Vec<u8>, TypedHeader), DecodingError> {
        let header = self
            .header
            .ok_or_else(|| DecodingError::InconsistentMetadata {
                sbn: 0,
                details: "no symbols provided".to_owned(),
            })?;
        if header.payload_len == 0 {
            return Ok((Vec::new(), header));
        }
        let pipeline = self
            .pipeline
            .ok_or_else(|| DecodingError::InconsistentMetadata {
                sbn: 0,
                details: "authenticated typed pipeline missing".to_owned(),
            })?;
        Ok((pipeline.into_data()?, header))
    }
}

#[cfg(test)]
mod tests;
