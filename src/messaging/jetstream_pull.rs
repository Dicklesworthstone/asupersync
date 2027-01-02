//! Incremental, finite JetStream pull requests.

use super::{
    Consumer, GlobalPullReservation, JsError, JsMessage, PullDeliveryCredit, PullReceive,
    PullRequestOptions, PullSubscriberState, build_pull_request_json, compute_client_deadline,
    finish_pull, is_pull_byte_limit_status, next_pull_event, pull_inbox_capacity,
    pull_message_bytes, pull_now, random_id,
};
use crate::cx::Cx;
use crate::messaging::nats::{
    NatsClient, NatsError, NatsRequestCollectionGuard, Subscription, SubscriptionEvent,
    nats_checkpoint, nats_io, status_reply,
};
use crate::tracing_compat::warn;
use crate::types::Time;
use std::fmt;

/// A bounded pull request that yields each delivery as soon as it arrives.
///
/// Obtain one with [`Consumer::pull_stream`] or
/// [`Consumer::pull_stream_with_options`]. Use [`Self::client`] to acknowledge
/// each returned message before waiting for the rest of the batch. Admission,
/// inbox capacity, acknowledgment credit, byte accounting and broker expiry
/// are the same as for the collecting pull APIs. The batch does not start
/// another request automatically and does not spawn a background drain.
///
/// Drain [`Self::next`] through `Ok(None)` or call [`Self::close`] to retire
/// the inbox and reuse the connection. Dropping an unfinished batch closes a
/// direct connection; on a supervised connection, the existing supervisor
/// retires the subscription. Unread deliveries are not acknowledged. Returned
/// messages retain their acknowledgment credit independently of this handle.
///
/// Dropping a pending `next` call, or cancelling only its per-read context,
/// leaves the batch and queued messages available for a later read. The
/// context used to create the batch continues to own its cancellation and
/// deadlines. If that owner is cancelled, close or drop the batch instead of
/// retrying with a different context. [`Self::close`] keeps a direct
/// connection then, too. Request timeouts do not restart between
/// messages, including time spent processing or acknowledging them.
/// Reads and cleanup check those deadlines; they do not interrupt caller code
/// between reads.
///
/// Interrupting a direct read while NATS finishes a protocol write can leave
/// the transport unusable because of its partial-write fence. Inbox ownership
/// is preserved, but continuing that server request is not guaranteed. Close
/// or drop the batch after a transport failure.
#[must_use = "drain the pull batch or close it to retire its subscription"]
pub struct PullBatch<'a> {
    // Field order is intentional: remove and empty the inbox, then retire the
    // direct transport, before releasing the remaining delivery/byte quota.
    subscription: Option<Subscription>,
    request: NatsRequestCollectionGuard<'a>,
    delivery_credit: Option<PullDeliveryCredit<'a>>,
    memory_reservation: Option<GlobalPullReservation<'a>>,
    owner: Cx,
    pull_state: PullSubscriberState,
    remaining_bytes: Option<usize>,
    client_deadline: Option<Time>,
    total_deadline: Option<Time>,
    incremental: bool,
}

impl fmt::Debug for PullBatch<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PullBatch")
            .field("batch_size", &self.pull_state.batch)
            .field("received", &self.pull_state.received())
            .field("termination", &self.pull_state.termination)
            .field("remaining_bytes", &self.remaining_bytes)
            .finish_non_exhaustive()
    }
}

impl Consumer {
    /// Start a finite pull and return each delivery without collecting the batch.
    ///
    /// Admission is immediate, like [`Self::pull`], and the default broker
    /// timeout is unchanged. For admission pacing or explicit byte/timeout
    /// bounds, use [`Self::pull_stream_paced_with_options`] or
    /// [`Self::pull_stream_with_options`].
    pub async fn pull_stream<'a>(
        &'a self,
        client: &'a mut NatsClient,
        cx: &Cx,
        batch: usize,
    ) -> Result<PullBatch<'a>, JsError> {
        self.pull_stream_with_options(client, cx, PullRequestOptions::new(batch))
            .await
    }

    /// Start an incremental pull with explicit message, byte and time bounds.
    ///
    /// Uses the same immediate admission policy as [`Self::pull_with_options`].
    /// The effective message count can be reduced by memory pressure or
    /// unreserved acknowledgment credit. See [`PullBatch`] for cancellation
    /// and connection retirement behavior.
    pub async fn pull_stream_with_options<'a>(
        &'a self,
        client: &'a mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
    ) -> Result<PullBatch<'a>, JsError> {
        let total_deadline = options.total_timeout.map(|timeout| pull_now(cx) + timeout);
        let (effective_batch, reservation) = self
            .reserve_immediate_pull(cx, options, total_deadline)
            .await?;
        PullBatch::start(
            self,
            client,
            cx,
            PullRequestOptions {
                batch: effective_batch,
                ..options
            },
            reservation,
            total_deadline,
            true,
        )
        .await
    }

    /// Wait for admission, then return a bounded incremental pull request.
    ///
    /// Pacing, cancellation and the optional total timeout follow
    /// [`Self::pull_paced_with_options`]. Once admitted, each `next` call
    /// delivers one message without waiting for the remaining batch.
    pub async fn pull_stream_paced_with_options<'a>(
        &'a self,
        client: &'a mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
    ) -> Result<PullBatch<'a>, JsError> {
        let total_deadline = options.total_timeout.map(|timeout| pull_now(cx) + timeout);
        let (effective_batch, reservation) = self
            .reserve_paced_pull_until(cx, options, total_deadline)
            .await?;
        PullBatch::start(
            self,
            client,
            cx,
            PullRequestOptions {
                batch: effective_batch,
                ..options
            },
            reservation,
            total_deadline,
            true,
        )
        .await
    }
}

impl<'a> PullBatch<'a> {
    pub(super) async fn start(
        consumer: &'a Consumer,
        client: &'a mut NatsClient,
        cx: &Cx,
        options: PullRequestOptions,
        reservation: GlobalPullReservation<'a>,
        total_deadline: Option<Time>,
        incremental: bool,
    ) -> Result<Self, JsError> {
        // Reserve actual acknowledgment slots before any wire effect. The
        // admitted global byte estimate can remain conservatively larger.
        let delivery_credit = consumer.reserve_pull_delivery(options.batch)?;
        let effective_batch = delivery_credit.remaining;
        let subject = format!(
            "{}.CONSUMER.MSG.NEXT.{}.{}",
            consumer.prefix, consumer.stream, consumer.name
        );
        let expires = if options.timeout.is_zero() {
            0_i64
        } else {
            options.timeout.as_nanos().min(i64::MAX as u128) as i64
        };
        let payload = build_pull_request_json(effective_batch, expires, options.max_bytes);
        // Arm before setup so a dropped streaming constructor cannot leave a
        // direct transport with an abandoned, partly dispatched request.
        let mut request =
            NatsRequestCollectionGuard::new(client, incremental || total_deadline.is_some());
        let subscription = if let Some(deadline) = total_deadline {
            request
                .client()
                .request_subscription_until(
                    cx,
                    &subject,
                    payload.as_bytes(),
                    pull_inbox_capacity(effective_batch),
                    deadline,
                )
                .await?
        } else {
            let subscribed = request
                .client()
                .subscribe_with_capacity(
                    cx,
                    &format!("_INBOX.{}", random_id(cx)),
                    pull_inbox_capacity(effective_batch),
                )
                .await;
            let subscription = match subscribed {
                Ok(subscription) => subscription,
                Err(error) => {
                    request.disarm_unless_cut_off();
                    return Err(error.into());
                }
            };
            if let Err(error) = request
                .client()
                .publish_request(cx, &subject, subscription.subject(), payload.as_bytes())
                .await
            {
                let _ = request
                    .client()
                    .retire_subscription_or_defer(cx, subscription.sid())
                    .await;
                request.disarm_unless_cut_off();
                return Err(error.into());
            }
            subscription
        };
        let collection_deadline =
            compute_client_deadline(pull_now(cx), options.timeout, Consumer::CLIENT_TIMEOUT_SLACK);
        let client_deadline = match (collection_deadline, total_deadline) {
            (Some(collection), Some(total)) => Some(collection.min(total)),
            (collection, total) => collection.or(total),
        };
        Ok(Self {
            subscription: Some(subscription),
            request,
            delivery_credit: Some(delivery_credit),
            memory_reservation: Some(reservation),
            owner: cx.clone(),
            pull_state: PullSubscriberState::new(effective_batch),
            remaining_bytes: options.max_bytes,
            client_deadline,
            total_deadline,
            incremental,
        })
    }

    /// The effective maximum number of messages admitted for this request.
    #[must_use]
    pub fn batch_size(&self) -> usize {
        self.pull_state.batch
    }

    /// The number of valid deliveries already returned by this request.
    #[must_use]
    pub fn received(&self) -> usize {
        self.pull_state.received()
    }

    /// Access the transport to acknowledge a delivery before the batch ends.
    pub fn client(&mut self) -> &mut NatsClient {
        self.request.client()
    }

    /// Receive one delivery, or retire the completed request and return `None`.
    ///
    /// Server expiry, a no-messages response, a byte-limit completion and the
    /// collection deadline end the batch normally. Other server errors and
    /// inbox overflow are reported. Earlier returned messages remain valid.
    /// A pending read can be dropped or cancelled without consuming a delivery;
    /// retrying it does not publish another pull or restart either deadline.
    /// Direct protocol writes retain their partial-write fence: an interrupted
    /// read preserves delivery ownership but does not guarantee transport
    /// reuse. Close or drop the batch after a transport failure.
    ///
    /// After the last `Some`, call again or use [`Self::close`] to complete
    /// subscription retirement. If cleanup fails, it can be retried by another
    /// `next`; dropping the batch instead closes a direct transport safely.
    pub async fn next(&mut self, cx: &Cx) -> Result<Option<JsMessage>, JsError> {
        while self.pull_state.is_active() {
            let receive = next_pull_event(
                self.request.client(),
                &self.owner,
                self.subscription
                    .as_mut()
                    .expect("active pull retains its subscription"),
                self.client_deadline,
                self.total_deadline,
            );
            // Keep both contexts active: the batch owner supplies deadlines,
            // while a caller may cancel only this read without losing data.
            let event = if self.incremental {
                nats_io(cx, receive).await
            } else {
                receive.await
            };
            match event {
                Ok(PullReceive::Event(Some(SubscriptionEvent::Message(message)))) => {
                    match status_reply(&message) {
                        Some((404 | 408, _)) => {
                            self.pull_state.observe_request_end();
                            continue;
                        }
                        Some((409, ref error))
                            if self.remaining_bytes.is_some()
                                && is_pull_byte_limit_status(error) =>
                        {
                            self.pull_state.observe_request_end();
                            continue;
                        }
                        Some((_, error)) => {
                            self.pull_state.observe_error(error.into());
                            continue;
                        }
                        None => {}
                    }
                    if let Some(remaining) = self.remaining_bytes.as_mut() {
                        let size = pull_message_bytes(&message);
                        if size > *remaining {
                            self.pull_state.observe_error(JsError::Nats(NatsError::Protocol(
                                "JetStream pull response exceeds requested max_bytes".to_string(),
                            )));
                            continue;
                        }
                        *remaining -= size;
                    }
                    let delivery = Consumer::parse_js_message(message, None).map(|message| {
                        self.delivery_credit
                            .as_mut()
                            .expect("active pull retains its delivery credit")
                            .admit(message)
                    });
                    match delivery {
                        Some(Ok(message)) => {
                            self.pull_state.observe_parsed_message();
                            if self.remaining_bytes == Some(0) {
                                self.pull_state.observe_request_end();
                            }
                            // No await after removing a valid delivery from the
                            // inbox: cancellation cannot discard it or its credit.
                            return Ok(Some(message));
                        }
                        Some(Err(error)) => self.pull_state.observe_error(error),
                        None => self.pull_state.observe_ignored_message(),
                    }
                    // Every consumed byte counts, even in unparseable data.
                    if self.remaining_bytes == Some(0) {
                        self.pull_state.observe_request_end();
                    }
                }
                Ok(PullReceive::Event(Some(SubscriptionEvent::Lagged { dropped }))) => {
                    self.pull_state.observe_error(JsError::Nats(NatsError::Protocol(format!(
                        "JetStream pull inbox overflow: {dropped} messages dropped"
                    ))));
                }
                Ok(PullReceive::Event(None)) | Err(NatsError::Closed) => {
                    self.pull_state.observe_closed();
                }
                Ok(PullReceive::TimedOut) => self.pull_state.observe_timeout(),
                Err(NatsError::Cancelled) if self.incremental => {
                    return Err(NatsError::Cancelled.into());
                }
                Err(error) => self.pull_state.observe_error(error.into()),
            }
        }
        let retirement = self.retire(cx, false).await;
        if let Some(error) = self.pull_state.error.take() {
            return Err(error);
        }
        if self.incremental {
            retirement?;
        }
        Ok(None)
    }

    /// Retire this pull early without acknowledging unread deliveries.
    ///
    /// Releases unused admission reservations. Returned messages keep their
    /// own acknowledgment credit. An explicit total deadline also bounds
    /// cleanup; at that bound, NATS retires locally and closes a direct
    /// transport or delegates retirement to its existing supervisor.
    ///
    /// If `cx` or the context of the batch has ended, `close` returns the
    /// cancellation. Without a total deadline the connection stays usable: the
    /// next command of the client retires the subscription first. Only a write
    /// that was cut off still closes a direct transport.
    pub async fn close(mut self, cx: &Cx) -> Result<(), JsError> {
        self.pull_state.observe_request_end();
        let retirement = self.retire(cx, true).await;
        match self.pull_state.error.take() {
            Some(error) => Err(error),
            None => retirement,
        }
    }

    pub(super) async fn collect(mut self, cx: &Cx) -> Result<Vec<JsMessage>, JsError> {
        let mut messages = Vec::with_capacity(self.batch_size());
        while let Some(message) = self.next(cx).await? {
            messages.push(message);
        }
        finish_pull(messages, self.pull_state)
    }

    async fn retire(&mut self, cx: &Cx, closing: bool) -> Result<(), JsError> {
        let Some(subscription) = self.subscription.as_ref() else {
            // A dropped total-deadline retirement already owns transport
            // cleanup. Do not disarm an incompletely finished direct guard.
            self.release_capacity();
            return Ok(());
        };
        let sid = subscription.sid();
        if let Some(deadline) = self.total_deadline {
            let subscription = self.subscription.take().expect("subscription checked above");
            // This call transfers local SID retirement synchronously, even if
            // the returned cleanup future is dropped before its first poll.
            let retirement = self.request.client().retire_request_subscription_until(
                &self.owner,
                subscription,
                deadline,
            );
            let result = if self.incremental {
                nats_io(cx, async {
                    retirement.await;
                    Ok::<(), NatsError>(())
                })
                .await
            } else {
                retirement.await;
                Ok(())
            };
            self.request.disarm();
            self.release_capacity();
            result.map_err(Into::into)
        } else {
            // Keep the subscription in the batch while UNSUB is pending so
            // dropping this read preserves ownership and permits a retry.
            let result = if self.incremental {
                nats_io(cx, self.request.client().unsubscribe(&self.owner, sid)).await
            } else {
                self.request
                    .client()
                    .retire_subscription_or_defer(&self.owner, sid)
                    .await
            };
            // After an error `next` can be called again. Nobody can do that after
            // `close`, and an owner that has ended would be refused again. The
            // next command of the client sends the UNSUB then.
            let retired = result.is_ok()
                || !self.incremental
                || ((closing || nats_checkpoint(&self.owner).is_err())
                    && self.request.client().defer_unsubscribe(sid));
            if retired {
                #[allow(unused_variables)]
                if let Err(error) = &result {
                    warn!(sid, error = ?error, "JetStream pull unsubscribe failed");
                    #[cfg(not(feature = "tracing-integration"))]
                    let _ = error;
                }
                drop(self.subscription.take());
                self.request.disarm();
                self.release_capacity();
            }
            result.map_err(Into::into)
        }
    }

    fn release_capacity(&mut self) {
        drop(self.delivery_credit.take());
        drop(self.memory_reservation.take());
    }
}
