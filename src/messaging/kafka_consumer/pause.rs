//! Per-partition consumer backpressure with retained delivery ownership.

use super::{ConsumerState, KafkaConsumer, NullableConsumerRecord};
use crate::cx::Cx;
use crate::messaging::kafka::KafkaError;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "kafka")]
use super::{BaseConsumer, BrokerConsumerContext, BrokerPollOutcome, Consumer, TopicPartitionList};
#[cfg(feature = "kafka")]
use std::sync::Arc;

type Partition = (String, i32);

/// The result of changing consumption state for one assigned partition.
#[derive(Debug)]
pub struct KafkaPartitionControlResult {
    topic: String,
    partition: i32,
    error: Option<KafkaError>,
}

impl KafkaPartitionControlResult {
    /// Topic whose consumption state was requested.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Partition whose consumption state was requested.
    #[must_use]
    pub fn partition(&self) -> i32 {
        self.partition
    }

    /// The native partition result. An overall successful call can contain errors.
    pub fn result(&self) -> Result<(), &KafkaError> {
        self.error.as_ref().map_or(Ok(()), Err)
    }
}

/// Results of a pause or resume request, in topic/partition order.
///
/// Inspect every partition or call [Self::all_succeeded]. Native Kafka reports
/// errors per partition even when its overall pause/resume call succeeds.
/// Successful changes are published by the admitted native operation before
/// its ownership lease retires, including when its async waiter was dropped.
#[derive(Debug)]
pub struct KafkaPartitionControlReport {
    pause: bool,
    partitions: Vec<KafkaPartitionControlResult>,
}

impl KafkaPartitionControlReport {
    /// Whether the requested operation was a pause, rather than a resume.
    #[must_use]
    pub fn requested_pause(&self) -> bool {
        self.pause
    }

    /// Each requested partition and its individual result.
    #[must_use]
    pub fn partitions(&self) -> &[KafkaPartitionControlResult] {
        &self.partitions
    }

    /// Whether every requested partition changed consumption state successfully.
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.partitions.iter().all(|entry| entry.error.is_none())
    }
}

/// A paused partition can retain the single record already admitted by an
/// abandoned native poll. The native pause prevents new fetch deliveries for
/// that partition; unrelated partitions remain pollable.
#[derive(Debug, Default)]
pub(super) struct PauseState {
    pub(super) partitions: BTreeSet<Partition>,
    records: BTreeMap<Partition, NullableConsumerRecord>,
    bytes: usize,
    pub(super) native_epoch: u64,
}

impl PauseState {
    pub(super) fn clear(&mut self) {
        self.partitions.clear();
        self.records.clear();
        self.bytes = 0;
        self.native_epoch = self.native_epoch.saturating_add(1);
    }

    pub(super) fn remove_record(&mut self, key: &Partition) {
        if let Some(record) = self.records.remove(key) {
            self.bytes -= retained_record_bytes(&record);
        }
    }

    pub(super) fn retain_assignments(&mut self, assigned: &BTreeSet<Partition>) {
        self.partitions.retain(|key| assigned.contains(key));
        self.records.retain(|key, _| assigned.contains(key));
        self.recount_bytes();
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn rebase_after_rebalance(
        &mut self,
        assigned: &BTreeSet<Partition>,
        previous: &BTreeMap<Partition, i64>,
        observed: &BTreeMap<Partition, i64>,
        attempted: &BTreeSet<Partition>,
        completed: &BTreeMap<Partition, i64>,
    ) {
        self.partitions.retain(|key| assigned.contains(key));
        self.records.retain(|key, _| {
            assigned.contains(key)
                && !completed.contains_key(key)
                && (!attempted.contains(key)
                    || observed
                        .get(key)
                        .zip(previous.get(key))
                        .is_some_and(|(current, old)| current == old))
        });
        self.recount_bytes();
    }

    fn recount_bytes(&mut self) {
        self.bytes = self
            .records
            .values()
            .map(retained_record_bytes)
            .fold(0, usize::saturating_add);
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn has_ready_record(&self) -> bool {
        self.records.keys().any(|key| !self.partitions.contains(key))
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn take_ready_record(&mut self) -> Option<NullableConsumerRecord> {
        let key = self
            .records
            .keys()
            .find(|key| !self.partitions.contains(*key))?
            .clone();
        self.take_ready_record_for(&key)
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn take_ready_record_for(
        &mut self,
        key: &Partition,
    ) -> Option<NullableConsumerRecord> {
        if self.partitions.contains(key) {
            return None;
        }
        let record = self.records.remove(key)?;
        self.bytes -= retained_record_bytes(&record);
        Some(record)
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn can_retain(&self, record: &NullableConsumerRecord) -> bool {
        !self
            .records
            .contains_key(&(record.topic.clone(), record.partition))
            && self.records.len() < KafkaConsumer::MAX_PAUSED_PARTITIONS
            && self.bytes.saturating_add(retained_record_bytes(record))
                <= KafkaConsumer::MAX_PAUSED_RECORD_BYTES
    }

    #[cfg(any(feature = "kafka", test))]
    pub(super) fn retain_record(
        &mut self,
        record: NullableConsumerRecord,
    ) -> Result<(), NullableConsumerRecord> {
        if !self.can_retain(&record) {
            return Err(record);
        }
        self.bytes += retained_record_bytes(&record);
        self.records
            .insert((record.topic.clone(), record.partition), record);
        Ok(())
    }

    #[cfg(feature = "kafka")]
    pub(super) fn has_matching_record(&self, topics: &BTreeSet<String>) -> bool {
        self.records
            .keys()
            .any(|(topic, _)| super::subscription_may_include_topic(topics, topic))
    }
}

fn retained_record_bytes(record: &NullableConsumerRecord) -> usize {
    record
        .topic
        .len()
        .saturating_add(record.key.as_ref().map_or(0, Vec::len))
        .saturating_add(record.payload.as_ref().map_or(0, Vec::len))
        .saturating_add(record.headers.iter().fold(0_usize, |size, (key, value)| {
            size.saturating_add(key.len())
                .saturating_add(value.as_ref().map_or(0, Vec::len))
        }))
}

pub(super) fn capacity_error() -> KafkaError {
    KafkaError::Config(
        "paused-record capacity exhausted; resume or drain retained records before pausing more"
            .to_string(),
    )
}

fn validate_generation(
    state: &ConsumerState,
    closed: bool,
    generation: u64,
    native_epoch: u64,
) -> Result<(), KafkaError> {
    if closed {
        return Err(KafkaError::Config("consumer is closed".to_string()));
    }
    if state.rebalance_generation != generation || state.pauses.native_epoch != native_epoch {
        return Err(KafkaError::Config(
            "consumer assignment changed before partition control".to_string(),
        ));
    }
    Ok(())
}

fn validate_assignment(
    state: &ConsumerState,
    requested: &BTreeSet<Partition>,
) -> Result<(), KafkaError> {
    if !requested.is_subset(&state.assigned_partitions) {
        return Err(KafkaError::Config(
            "partition is not assigned to this consumer".to_string(),
        ));
    }
    Ok(())
}

fn validate_pause_count(
    state: &ConsumerState,
    requested: &BTreeSet<Partition>,
) -> Result<(), KafkaError> {
    if state.pauses.partitions.union(requested).count() > KafkaConsumer::MAX_PAUSED_PARTITIONS {
        return Err(capacity_error());
    }
    Ok(())
}

fn publish_report(state: &mut ConsumerState, report: &KafkaPartitionControlReport) {
    for entry in &report.partitions {
        if entry.error.is_none() {
            let key = (entry.topic.clone(), entry.partition);
            if report.pause {
                state.pauses.partitions.insert(key);
            } else {
                state.pauses.partitions.remove(&key);
            }
        }
    }
}

#[cfg(feature = "kafka")]
fn validate_buffer_capacity(
    state: &ConsumerState,
    requested: &BTreeSet<Partition>,
    buffered: &Option<Result<BrokerPollOutcome, KafkaError>>,
) -> Result<(), KafkaError> {
    if let Some(Ok(outcome)) = buffered
        && let Some(record) = &outcome.record
        && requested.contains(&(record.topic.clone(), record.partition))
        && !state.pauses.can_retain(record)
    {
        return Err(capacity_error());
    }
    Ok(())
}

impl KafkaConsumer {
    /// Maximum number of simultaneously paused partitions and retained records.
    pub const MAX_PAUSED_PARTITIONS: usize = 1024;

    /// Maximum decoded topic/key/payload/header bytes retained for paused records.
    ///
    /// This bounds the additional paused-record buffer, not librdkafka's own
    /// configured queues or allocator overhead. At most one previously admitted
    /// record is retained per partition.
    pub const MAX_PAUSED_RECORD_BYTES: usize = 64 * 1024 * 1024;

    /// Pause selected assigned partitions while continuing to poll the others.
    ///
    /// The input uses the same topic/partition pairs as [Self::assigned_partitions].
    /// Empty, duplicate, unassigned and invalid partitions fail before native
    /// admission. A request is bound to the current ownership generation and is
    /// revalidated under the native operation lease.
    ///
    /// A record retained by a dropped poll is parked until resume so other
    /// partitions can make progress. The additional record buffer is
    /// bounded by [Self::MAX_PAUSED_PARTITIONS] and [Self::MAX_PAUSED_RECORD_BYTES].
    /// A pause that cannot reserve space for an already retained record fails
    /// before changing native state. If an unexpected native delivery exhausts
    /// that buffer, polling preserves the record in its existing result slot
    /// and returns a configuration error until retained records are drained or
    /// resumed. No offset is committed by pause or resume.
    ///
    /// Inspect the returned report: Kafka can reject individual partitions
    /// while accepting others. Successfully admitted native effects remain
    /// owned and publish their state even if this future is dropped. A poll
    /// that already returned a record before pause completed remains owned by
    /// its caller. Continue polling to serve native group callbacks and avoid
    /// exceeding the configured max.poll.interval.ms.
    ///
    /// Revocation removes a partition's pause and retained record. A full native
    /// assignment replaces pause state; cooperative assignment preserves pauses
    /// for partitions that remain owned. Explicit [Self::rebalance] reapplies
    /// pauses to retained ownership and repositions retained records consistently
    /// with its requested offsets.
    pub async fn pause_partitions(
        &self,
        cx: &Cx,
        partitions: &[(String, i32)],
    ) -> Result<KafkaPartitionControlReport, KafkaError> {
        self.control_partitions(cx, partitions, true).await
    }

    /// Resume selected assigned partitions, preserving their retained record order.
    ///
    /// A record retained while paused is returned before another native fetch
    /// can advance its partition. Native and per-partition errors have the same
    /// reporting and ownership rules as [Self::pause_partitions]. Resuming an
    /// already active assigned partition is permitted.
    pub async fn resume_partitions(
        &self,
        cx: &Cx,
        partitions: &[(String, i32)],
    ) -> Result<KafkaPartitionControlReport, KafkaError> {
        self.control_partitions(cx, partitions, false).await
    }

    /// Snapshot of partitions whose deliveries are currently paused locally.
    ///
    /// An admitted native operation publishes this state before its lease
    /// retires. A native group revocation or full assignment can remove entries.
    #[must_use]
    pub fn paused_partitions(&self) -> Vec<(String, i32)> {
        self.state.lock().pauses.partitions.iter().cloned().collect()
    }

    #[allow(clippy::too_many_lines)]
    async fn control_partitions(
        &self,
        cx: &Cx,
        partitions: &[(String, i32)],
        pause: bool,
    ) -> Result<KafkaPartitionControlReport, KafkaError> {
        super::consumer_checkpoint(cx)?;
        self.ensure_open()?;
        if self.broker_operations_feature_disabled() {
            return Err(KafkaError::FeatureDisabled);
        }
        let (requested, generation, native_epoch) = {
            let state = self.state.lock();
            if partitions.is_empty() {
                return Err(KafkaError::Config("partitions cannot be empty".to_string()));
            }
            if partitions.len() > state.assigned_partitions.len() {
                return Err(KafkaError::Config(
                    "partition control batch exceeds the current assignment".to_string(),
                ));
            }
            let mut requested = BTreeSet::new();
            for (topic, partition) in partitions {
                super::validate_partition_number(*partition)?;
                if topic.is_empty() || topic.as_bytes().contains(&0) {
                    return Err(KafkaError::InvalidTopic(topic.clone()));
                }
                if !requested.insert((topic.clone(), *partition)) {
                    return Err(KafkaError::Config(
                        "duplicate topic/partition entry in partition control".to_string(),
                    ));
                }
            }
            validate_assignment(&state, &requested)?;
            if pause {
                validate_pause_count(&state, &requested)?;
            }
            (requested, state.rebalance_generation, state.pauses.native_epoch)
        };

        #[cfg(feature = "kafka")]
        if let Some((consumer, operations)) = self.broker_backend() {
            let state = Arc::clone(&self.state);
            let closed = Arc::clone(&self.closed);
            let buffered = Arc::clone(&self.buffered_outcome);
            let operation_cx = cx.clone();
            super::refuse_when_blocking_forbidden(cx)?;
            let result = crate::runtime::spawn_blocking::spawn_blocking_on_thread(move || {
                let _lease = operations.lock();
                super::consumer_checkpoint(&operation_cx)?;
                {
                    let buffered = buffered.lock();
                    let state = state.lock();
                    validate_generation(
                        &state,
                        closed.load(super::Ordering::Acquire),
                        generation,
                        native_epoch,
                    )?;
                    validate_assignment(&state, &requested)?;
                    if pause {
                        validate_pause_count(&state, &requested)?;
                        validate_buffer_capacity(&state, &requested, &buffered)?;
                    }
                }
                let assigned: BTreeSet<_> = consumer
                    .assignment()
                    .map_err(super::map_consumer_error)?
                    .to_topic_map()
                    .into_keys()
                    .collect();
                if !requested.is_subset(&assigned) {
                    return Err(KafkaError::Config(
                        "native consumer assignment changed before partition control".to_string(),
                    ));
                }
                let report = native_control(&consumer, &requested, pause)?;
                #[cfg(test)]
                let hook = operations.after_partition_control_native.lock().take();
                #[cfg(test)]
                if let Some(hook) = hook {
                    let _ = hook.published.send_blocking(());
                    hook.release
                        .recv_timeout(std::time::Duration::from_secs(20))
                        .expect("release the native partition-control witness");
                }
                let _buffered = buffered.lock();
                let mut state = state.lock();
                if closed.load(super::Ordering::Acquire) {
                    state.pauses.clear();
                    return Err(KafkaError::Config("consumer is closed".to_string()));
                }
                publish_report(&mut state, &report);
                Ok(report)
            })
            .await;
            self.state_notify.notify_waiters();
            return result;
        }

        let report = KafkaPartitionControlReport {
            pause,
            partitions: requested
                .iter()
                .map(|(topic, partition)| KafkaPartitionControlResult {
                    topic: topic.clone(),
                    partition: *partition,
                    error: None,
                })
                .collect(),
        };
        let mut state = self.state.lock();
        validate_generation(
            &state,
            self.closed.load(super::Ordering::Acquire),
            generation,
            native_epoch,
        )?;
        validate_assignment(&state, &requested)?;
        if pause {
            validate_pause_count(&state, &requested)?;
        }
        publish_report(&mut state, &report);
        drop(state);
        self.state_notify.notify_waiters();
        Ok(report)
    }
}

#[cfg(feature = "kafka")]
fn native_control(
    consumer: &BaseConsumer<BrokerConsumerContext>,
    requested: &BTreeSet<Partition>,
    pause: bool,
) -> Result<KafkaPartitionControlReport, KafkaError> {
    let mut partitions = TopicPartitionList::new();
    for (topic, partition) in requested {
        partitions.add_partition(topic, *partition);
    }
    if pause {
        consumer.pause(&partitions)
    } else {
        consumer.resume(&partitions)
    }
    .map_err(super::map_consumer_error)?;
    // librdkafka returns NO_ERROR for the call and writes each partition's
    // actual error into this list. The Rust wrapper checks only the call.
    Ok(KafkaPartitionControlReport {
        pause,
        partitions: partitions
            .elements()
            .into_iter()
            .map(|entry| KafkaPartitionControlResult {
                topic: entry.topic().to_string(),
                partition: entry.partition(),
                error: entry.error().err().map(super::map_consumer_error),
            })
            .collect(),
    })
}

/// Explicit assignment may reset native pause flags. Reapply the local gate
/// to still-owned partitions before publishing that assignment's completion.
#[cfg(feature = "kafka")]
pub(super) fn reapply_after_rebalance(
    consumer: &BaseConsumer<BrokerConsumerContext>,
    desired: &BTreeSet<Partition>,
    observed: &super::BrokerSnapshot,
) -> Result<(), KafkaError> {
    let paused: BTreeSet<_> = desired
        .intersection(&observed.assigned_partitions)
        .cloned()
        .collect();
    if paused.is_empty() {
        return Ok(());
    }
    let report = native_control(consumer, &paused, true)?;
    report
        .partitions
        .into_iter()
        .find_map(|entry| entry.error)
        .map_or(Ok(()), Err)
}

/// Callback bookkeeping runs under the same native serialization owner as
/// poll/close. It must never acquire the buffered-result lock.
#[cfg(feature = "kafka")]
pub(super) fn observe_native_rebalance(
    state: &mut ConsumerState,
    cooperative: bool,
    error: super::RDKafkaRespErr,
    partitions: &TopicPartitionList,
    succeeded: bool,
) {
    state.pauses.native_epoch = state.pauses.native_epoch.saturating_add(1);
    if !succeeded {
        return;
    }
    match (error, cooperative) {
        (
            super::RDKafkaRespErr::RD_KAFKA_RESP_ERR__ASSIGN_PARTITIONS
            | super::RDKafkaRespErr::RD_KAFKA_RESP_ERR__REVOKE_PARTITIONS,
            true,
        ) => {
            for entry in partitions.elements() {
                let key = (entry.topic().to_string(), entry.partition());
                state.pauses.partitions.remove(&key);
                state.pauses.remove_record(&key);
            }
        }
        _ => state.pauses.clear(),
    }
}


#[cfg(test)]
#[path = "pause_tests.rs"]
mod tests;
