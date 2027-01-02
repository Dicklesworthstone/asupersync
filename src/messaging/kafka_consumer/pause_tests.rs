#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::future_not_send
)]

use super::*;
use super::super::{ConsumerConfig, TopicPartitionOffset};
use crate::test_utils::run_test_with_cx;
#[cfg(not(feature = "kafka"))]
use std::future::Future;
#[cfg(not(feature = "kafka"))]
use std::sync::Arc;
#[cfg(not(feature = "kafka"))]
use std::task::{Wake, Waker};
#[cfg(not(feature = "kafka"))]
use std::time::Duration;

fn record(partition: i32, offset: i64) -> NullableConsumerRecord {
    NullableConsumerRecord {
        topic: "pause-records".to_string(),
        partition,
        offset,
        key: Some(b"key".to_vec()),
        payload: None,
        timestamp: Some(1700000000000),
        headers: vec![
            ("same".to_string(), None),
            ("same".to_string(), Some(Vec::new())),
        ],
    }
}

#[test]
fn partition_control_rejects_invalid_batches_without_changing_ownership() {
    run_test_with_cx(|cx| async move {
        let consumer = KafkaConsumer::new(ConsumerConfig::default()).unwrap();
        consumer.subscribe(&cx, &["pause-records"]).await.unwrap();
        consumer
            .rebalance(
                &cx,
                &[
                    TopicPartitionOffset::new("pause-records", 0, 3),
                    TopicPartitionOffset::new("pause-records", 1, 7),
                ],
            )
            .await
            .unwrap();
        let assigned = consumer.assigned_partitions();
        let generation = consumer.rebalance_generation();
        for invalid in [
            Vec::new(),
            vec![("pause-records".to_string(), 0); 2],
            vec![("pause-records".to_string(), -1)],
            vec![("pause-records".to_string(), 2)],
            vec![("another-topic".to_string(), 0)],
            vec![(String::new(), 0)],
            vec![("nul\0topic".to_string(), 0)],
        ] {
            assert!(consumer.pause_partitions(&cx, &invalid).await.is_err());
            assert!(consumer.resume_partitions(&cx, &invalid).await.is_err());
            assert!(consumer.paused_partitions().is_empty());
            assert_eq!(consumer.assigned_partitions(), assigned);
            assert_eq!(consumer.rebalance_generation(), generation);
            assert_eq!(consumer.position("pause-records", 0), Some(3));
            assert_eq!(consumer.position("pause-records", 1), Some(7));
        }
        let report = consumer
            .pause_partitions(
                &cx,
                &[("pause-records".to_string(), 1), ("pause-records".to_string(), 0)],
            )
            .await
            .unwrap();
        assert!(report.requested_pause());
        assert!(report.all_succeeded());
        assert_eq!(report.partitions()[0].topic(), "pause-records");
        assert_eq!(report.partitions()[0].partition(), 0);
        assert!(report.partitions()[0].result().is_ok());
        assert_eq!(consumer.paused_partitions(), assigned);
        assert_eq!(consumer.committed_offset("pause-records", 0), None);
        consumer.close(&cx).await.unwrap();
        assert!(consumer.paused_partitions().is_empty());
        assert!(consumer.resume_partitions(&cx, &assigned).await.is_err());
    });
}

#[test]
fn partition_control_publishes_only_successful_partition_results() {
    let mut state = ConsumerState::default();
    state.pauses.partitions.insert(("pause-records".to_string(), 1));
    let report = KafkaPartitionControlReport {
        pause: true,
        partitions: vec![
            KafkaPartitionControlResult {
                topic: "pause-records".to_string(),
                partition: 0,
                error: None,
            },
            KafkaPartitionControlResult {
                topic: "pause-records".to_string(),
                partition: 2,
                error: Some(KafkaError::Broker("partition unavailable".to_string())),
            },
        ],
    };
    assert!(!report.all_succeeded());
    publish_report(&mut state, &report);
    assert_eq!(
        state.pauses.partitions,
        BTreeSet::from([("pause-records".to_string(), 0), ("pause-records".to_string(), 1)])
    );
    let resume = KafkaPartitionControlReport {
        pause: false,
        partitions: vec![
            KafkaPartitionControlResult {
                topic: "pause-records".to_string(),
                partition: 0,
                error: Some(KafkaError::Broker("resume refused".to_string())),
            },
            KafkaPartitionControlResult {
                topic: "pause-records".to_string(),
                partition: 1,
                error: None,
            },
        ],
    };
    publish_report(&mut state, &resume);
    assert_eq!(state.pauses.partitions, BTreeSet::from([("pause-records".to_string(), 0)]));
    state.rebalance_generation = 7;
    state.pauses.native_epoch = 3;
    assert!(validate_generation(&state, false, 7, 3).is_ok());
    assert!(validate_generation(&state, false, 7, 2).is_err());
    assert!(validate_generation(&state, false, 6, 3).is_err());
    assert!(validate_generation(&state, true, 7, 3).is_err());
}

#[test]
fn paused_delivery_buffer_bounds_bytes_without_discarding_failed_admission() {
    let mut paused = PauseState::default();
    let mut full = record(0, 5);
    full.payload = Some(vec![
        0;
        KafkaConsumer::MAX_PAUSED_RECORD_BYTES - retained_record_bytes(&full)
    ]);
    assert!(paused.can_retain(&full));
    paused.retain_record(full).unwrap();
    assert_eq!(paused.bytes, KafkaConsumer::MAX_PAUSED_RECORD_BYTES);

    let refused = paused.retain_record(record(1, 8)).unwrap_err();
    assert_eq!((refused.partition, refused.offset), (1, 8));
    assert!(refused.payload.is_none());
    assert_eq!(refused.headers, record(1, 8).headers);
    assert_eq!(paused.records.len(), 1);
    assert_eq!(paused.bytes, KafkaConsumer::MAX_PAUSED_RECORD_BYTES);

    paused.partitions.insert(("pause-records".to_string(), 0));
    assert!(!paused.has_ready_record());
    assert!(paused.take_ready_record().is_none());
    paused.partitions.clear();
    let delivered = paused.take_ready_record().unwrap();
    assert_eq!(delivered.offset, 5);
    assert_eq!(paused.bytes, 0);
    assert!(paused.take_ready_record().is_none());
}

#[test]
fn paused_delivery_buffer_bounds_partition_count_and_retires_repositioned_data() {
    let mut paused = PauseState::default();
    for partition in 0..KafkaConsumer::MAX_PAUSED_PARTITIONS {
        paused.retain_record(record(partition as i32, 4)).unwrap();
    }
    assert!(paused.retain_record(record(2000, 4)).is_err());
    assert!(paused.retain_record(record(0, 9)).is_err());
    assert_eq!(paused.records[&("pause-records".to_string(), 0)].offset, 4);

    let zero = ("pause-records".to_string(), 0);
    let one = ("pause-records".to_string(), 1);
    let two = ("pause-records".to_string(), 2);
    paused.partitions = BTreeSet::from([zero.clone(), one.clone(), two.clone()]);
    paused.rebase_after_rebalance(
        &BTreeSet::from([zero.clone(), one.clone()]),
        &BTreeMap::from([(zero.clone(), 5), (one.clone(), 5)]),
        &BTreeMap::from([(zero.clone(), 10), (one.clone(), 5)]),
        &BTreeSet::from([zero.clone(), one.clone()]),
        &BTreeMap::from([(zero.clone(), 10)]),
    );
    assert_eq!(paused.partitions, BTreeSet::from([zero, one.clone()]));
    assert_eq!(paused.records.len(), 1);
    assert_eq!(paused.records[&one].offset, 4);
    assert_eq!(paused.bytes, retained_record_bytes(&record(1, 4)));
    paused.clear();
    assert!(paused.records.is_empty());
    assert!(paused.partitions.is_empty());
    assert_eq!(paused.bytes, 0);
}

#[cfg(not(feature = "kafka"))]
#[derive(Default)]
struct ResumeWake(std::sync::atomic::AtomicUsize);

#[cfg(not(feature = "kafka"))]
impl Wake for ResumeWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(not(feature = "kafka"))]
#[test]
fn deterministic_pause_serves_other_partition_and_resume_wakes_a_waiter() {
    use super::super::AutoOffsetReset;
    use crate::messaging::kafka::{
        KafkaProducer, ProducerConfig, lock_deterministic_broker_for_tests,
    };
    let _broker = lock_deterministic_broker_for_tests();
    run_test_with_cx(|cx| async move {
        let topic = "pause-local-fairness";
        let producer = KafkaProducer::new(ProducerConfig::default()).unwrap();
        for partition in [0, 1] {
            producer.send(&cx, topic, None, b"value", Some(partition)).await.unwrap();
        }
        let consumer = KafkaConsumer::new(
            ConsumerConfig::default().auto_offset_reset(AutoOffsetReset::Earliest),
        )
        .unwrap();
        consumer.subscribe(&cx, &[topic]).await.unwrap();
        consumer
            .rebalance(
                &cx,
                &[
                    TopicPartitionOffset::new(topic, 0, 0),
                    TopicPartitionOffset::new(topic, 1, 0),
                ],
            )
            .await
            .unwrap();
        let zero = [(topic.to_string(), 0)];
        consumer.pause_partitions(&cx, &zero).await.unwrap();
        let other = consumer.poll_nullable(&cx, Duration::ZERO).await.unwrap().unwrap();
        assert_eq!((other.partition, other.offset), (1, 0));
        assert_eq!(consumer.position(topic, 0), Some(0));

        let wake = Arc::new(ResumeWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        let mut task = std::task::Context::from_waker(&waker);
        let mut polling = Box::pin(consumer.poll_nullable(&cx, Duration::from_secs(30)));
        assert!(polling.as_mut().poll(&mut task).is_pending());
        assert_eq!(consumer.state_notify.waiter_count(), 1);
        consumer.resume_partitions(&cx, &zero).await.unwrap();
        assert!(wake.0.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let resumed = polling.await.unwrap().unwrap();
        assert_eq!((resumed.partition, resumed.offset), (0, 0));
        assert!(consumer.poll_nullable(&cx, Duration::ZERO).await.unwrap().is_none());
        assert_eq!(consumer.state_notify.waiter_count(), 0);
        consumer.close(&cx).await.unwrap();
    });
}

#[cfg(feature = "kafka")]
#[test]
fn group_rebalance_retires_only_changed_pause_ownership_and_invalidates_queued_calls() {
    use super::super::RDKafkaRespErr;
    let mut state = ConsumerState::default();
    let zero = ("pause-records".to_string(), 0);
    let one = ("pause-records".to_string(), 1);
    state.pauses.partitions = BTreeSet::from([zero.clone(), one.clone()]);
    state.pauses.retain_record(record(0, 4)).unwrap();
    state.pauses.retain_record(record(1, 7)).unwrap();
    let mut changed = TopicPartitionList::new();
    changed.add_partition("pause-records", 0);
    observe_native_rebalance(
        &mut state,
        true,
        RDKafkaRespErr::RD_KAFKA_RESP_ERR__REVOKE_PARTITIONS,
        &changed,
        true,
    );
    assert_eq!(state.pauses.partitions, BTreeSet::from([one.clone()]));
    assert!(!state.pauses.records.contains_key(&zero));
    assert_eq!(state.pauses.records[&one].offset, 7);
    let epoch = state.pauses.native_epoch;
    observe_native_rebalance(
        &mut state,
        true,
        RDKafkaRespErr::RD_KAFKA_RESP_ERR__ASSIGN_PARTITIONS,
        &changed,
        false,
    );
    assert_eq!(state.pauses.native_epoch, epoch + 1);
    assert_eq!(state.pauses.records[&one].offset, 7);
    observe_native_rebalance(
        &mut state,
        false,
        RDKafkaRespErr::RD_KAFKA_RESP_ERR__ASSIGN_PARTITIONS,
        &changed,
        true,
    );
    assert!(state.pauses.partitions.is_empty());
    assert!(state.pauses.records.is_empty());
    assert_eq!(state.pauses.bytes, 0);
}

#[cfg(all(feature = "kafka", not(target_arch = "wasm32")))]
mod native {
    use super::*;
    use super::super::super::{
        AutoOffsetReset, BrokerOperations, BrokerPollOutcome, BufferedRecordHook,
        capture_broker_snapshot,
        consumer_record_from_message,
    };
    use std::future::{Future, poll_fn};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use crate::cx::ChildRegionSpec;
    use crate::cx::resource_bracket::{BracketConfig, BracketUseFuture};
    use crate::runtime::RuntimeBuilder;
    use crate::types::{Budget, Outcome};

    const TOPIC: &str = "pause-native-records";

    #[derive(Clone, Copy)]
    enum Scenario {
        RetainedProgress,
        FallbackOrdering,
        SeekAndRebalance,
        DroppedControl,
        StaleControl,
        PartialErrors,
        ClosingControl,
    }

    fn fixture(bootstrap: &str) {
        use rdkafka::message::{Header, OwnedHeaders};
        use rdkafka::producer::{BaseProducer, BaseRecord, Producer};
        let producer: BaseProducer = rdkafka::ClientConfig::new()
            .set("bootstrap.servers", bootstrap)
            .set("message.timeout.ms", "10000")
            .create()
            .unwrap();
        for partition in [0, 1] {
            for payload in [Some(&b"first"[..]), None, Some(&b""[..]), Some(&b"tail"[..])] {
                let headers = OwnedHeaders::new()
                    .insert(Header { key: "same", value: None::<&[u8]> })
                    .insert(Header { key: "same", value: Some(&b""[..]) });
                let mut record: BaseRecord<'_, [u8], [u8]> = BaseRecord::to(TOPIC)
                    .partition(partition)
                    .key(&b"key"[..])
                    .timestamp(1700000000000)
                    .headers(headers);
                record.payload = payload;
                producer.send(record).unwrap();
            }
        }
        producer.flush(Duration::from_secs(10)).unwrap();
    }

    fn pair(partition: i32) -> [(String, i32); 1] {
        [(TOPIC.to_string(), partition)]
    }

    async fn next(cx: &Cx, consumer: &KafkaConsumer) -> NullableConsumerRecord {
        consumer
            .poll_nullable(cx, Duration::from_secs(10))
            .await
            .unwrap()
            .expect("next record from the native mock broker")
    }

    async fn witnessed<F: Future + ?Sized>(
        cx: &Cx,
        mut operation: Pin<&mut F>,
        reached: &mut crate::channel::oneshot::Receiver<()>,
    ) {
        let mut witness = Box::pin(reached.recv(cx));
        poll_fn(|task| {
            assert!(operation.as_mut().poll(task).is_pending());
            witness.as_mut().poll(task)
        })
        .await
        .expect("native operation reached the retained witness");
    }

    async fn retired(operations: Arc<BrokerOperations>) {
        crate::runtime::spawn_blocking::spawn_blocking_on_thread(move || {
            drop(operations.lock());
        })
        .await;
    }

    fn park_control(
        operations: &BrokerOperations,
    ) -> (crate::channel::oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (published, reached) = crate::channel::oneshot::channel();
        let (release, await_release) = std::sync::mpsc::channel();
        *operations.after_partition_control_native.lock() = Some(BufferedRecordHook {
            published,
            release: await_release,
        });
        (reached, release)
    }

    async fn retain_tombstone(
        cx: &Cx,
        consumer: &KafkaConsumer,
        operations: &Arc<BrokerOperations>,
    ) {
        consumer.pause_partitions(cx, &pair(1)).await.unwrap();
        let first = next(cx, consumer).await;
        assert_eq!((first.partition, first.offset), (0, 0));
        let (published, mut reached) = crate::channel::oneshot::channel();
        let (release, await_release) = std::sync::mpsc::channel();
        *operations.after_record_buffered.lock() = Some(BufferedRecordHook {
            published,
            release: await_release,
        });
        let mut polling = Box::pin(consumer.poll_nullable(cx, Duration::from_secs(10)));
        witnessed(cx, polling.as_mut(), &mut reached).await;
        drop(polling);
        release.send(()).unwrap();
        retired(Arc::clone(operations)).await;
        {
            let buffered = consumer.buffered_outcome.lock();
            let retained = buffered.as_ref().unwrap().as_ref().unwrap().record.as_ref().unwrap();
            assert_eq!((retained.partition, retained.offset), (0, 1));
            assert!(retained.payload.is_none());
        }
        consumer.pause_partitions(cx, &pair(0)).await.unwrap();
        consumer.resume_partitions(cx, &pair(1)).await.unwrap();
        let other = next(cx, consumer).await;
        assert_eq!((other.partition, other.offset), (1, 0));
        assert_eq!(consumer.state.lock().pauses.records.len(), 1);
        assert!(consumer.buffered_outcome.lock().is_none());
        assert_eq!(consumer.position(TOPIC, 0), Some(2));
        assert_eq!(consumer.committed_offset(TOPIC, 0), None);
    }

    async fn assert_other_tail(cx: &Cx, consumer: &KafkaConsumer, start: i64) {
        for offset in start..4 {
            let other = next(cx, consumer).await;
            assert_eq!((other.partition, other.offset), (1, offset));
        }
        assert!(
            consumer
                .poll_nullable(cx, Duration::from_millis(100))
                .await
                .unwrap()
                .is_none(),
            "paused records must stay withheld while native polling remains live"
        );
    }

    async fn retained_progress(cx: &Cx, consumer: &KafkaConsumer, operations: &Arc<BrokerOperations>) {
        retain_tombstone(cx, consumer, operations).await;
        for topics in [vec![TOPIC], vec!["^pause-native-.*"]] {
            assert!(matches!(
                consumer.subscribe(cx, &topics).await,
                Err(KafkaError::Config(message)) if message.contains("retained record")
            ));
        }
        assert_other_tail(cx, consumer, 1).await;
        assert_eq!(consumer.paused_partitions(), pair(0).to_vec());
        let report = consumer.resume_partitions(cx, &pair(0)).await.unwrap();
        assert!(!report.requested_pause());
        assert!(report.all_succeeded());
        let tombstone = next(cx, consumer).await;
        assert_eq!((tombstone.partition, tombstone.offset), (0, 1));
        assert!(tombstone.payload.is_none());
        assert_eq!(tombstone.key.as_deref(), Some(&b"key"[..]));
        assert_eq!(tombstone.timestamp, Some(1700000000000));
        assert_eq!(tombstone.headers, vec![
            ("same".to_string(), None),
            ("same".to_string(), Some(Vec::new())),
        ]);
        for (offset, payload) in [(2, &b""[..]), (3, &b"tail"[..])] {
            let record = next(cx, consumer).await;
            assert_eq!((record.partition, record.offset), (0, offset));
            assert_eq!(record.payload.as_deref(), Some(payload));
        }
        assert!(consumer.poll_nullable(cx, Duration::ZERO).await.unwrap().is_none());
        assert_eq!(consumer.state.lock().pauses.bytes, 0);
    }

    async fn fallback_ordering(
        cx: &Cx,
        consumer: &KafkaConsumer,
        operations: &Arc<BrokerOperations>,
    ) {
        retain_tombstone(cx, consumer, operations).await;
        consumer.pause_partitions(cx, &pair(1)).await.unwrap();

        // Deliberately let the native backend fetch one more real record
        // despite the local gate, as can happen after failed pause reapply.
        // The wrapper must preserve both admitted deliveries in order.
        let (native, operations) = consumer.broker_backend().unwrap();
        let outcome = crate::runtime::spawn_blocking::spawn_blocking_on_thread(move || {
            let _lease = operations.lock();
            let mut partitions = TopicPartitionList::new();
            partitions.add_partition(TOPIC, 0);
            native.resume(&partitions).map_err(super::super::super::map_consumer_error)?;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(10) {
                if let Some(Ok(message)) = native.poll(Duration::from_millis(50)) {
                    let record = consumer_record_from_message(&message);
                    let snapshot = capture_broker_snapshot(&native)?;
                    return Ok(BrokerPollOutcome {
                        record: Some(record),
                        snapshot,
                        transient_error: None,
                    });
                }
            }
            Err(KafkaError::Broker("extra native delivery did not arrive".to_string()))
        })
        .await
        .unwrap();
        let extra = outcome.record.as_ref().unwrap();
        assert_eq!((extra.partition, extra.offset), (0, 2));
        *consumer.buffered_outcome.lock() = Some(Ok(outcome));
        assert!(matches!(
            consumer.pause_partitions(cx, &pair(0)).await,
            Err(KafkaError::Config(message)) if message.contains("capacity")
        ));
        assert!(matches!(
            consumer.poll_nullable(cx, Duration::ZERO).await,
            Err(KafkaError::Config(message)) if message.contains("capacity")
        ));
        assert_eq!(consumer.state.lock().pauses.records[&(TOPIC.to_string(), 0)].offset, 1);
        consumer.resume_partitions(cx, &pair(0)).await.unwrap();
        for offset in [1, 2, 3] {
            let record = next(cx, consumer).await;
            assert_eq!((record.partition, record.offset), (0, offset));
        }
        assert_eq!(consumer.state.lock().pauses.bytes, 0);
    }

    async fn seek_and_rebalance(cx: &Cx, consumer: &KafkaConsumer, operations: &Arc<BrokerOperations>) {
        retain_tombstone(cx, consumer, operations).await;
        consumer.seek(cx, &TopicPartitionOffset::new(TOPIC, 0, 3)).await.unwrap();
        assert!(consumer.state.lock().pauses.records.is_empty());
        assert_eq!(consumer.paused_partitions(), pair(0).to_vec());
        assert_other_tail(cx, consumer, 1).await;
        consumer
            .rebalance(cx, &[
                TopicPartitionOffset::new(TOPIC, 0, 2),
                TopicPartitionOffset::new(TOPIC, 1, 0),
            ])
            .await
            .unwrap();
        assert_eq!(consumer.paused_partitions(), pair(0).to_vec());
        assert_other_tail(cx, consumer, 0).await;
        consumer.resume_partitions(cx, &pair(0)).await.unwrap();
        let after_seek = next(cx, consumer).await;
        assert_eq!((after_seek.partition, after_seek.offset), (0, 2));
        assert_eq!(after_seek.payload.as_deref(), Some(&b""[..]));
        consumer.pause_partitions(cx, &pair(0)).await.unwrap();
        consumer
            .rebalance(cx, &[TopicPartitionOffset::new(TOPIC, 1, 4)])
            .await
            .unwrap();
        assert!(consumer.paused_partitions().is_empty());
        assert!(consumer.state.lock().pauses.records.is_empty());
        assert!(consumer.resume_partitions(cx, &pair(0)).await.is_err());
    }

    async fn dropped_control(cx: &Cx, consumer: &KafkaConsumer, operations: &Arc<BrokerOperations>) {
        let zero = pair(0);
        let (mut reached, release) = park_control(operations);
        let mut pausing = Box::pin(consumer.pause_partitions(cx, &zero));
        witnessed(cx, pausing.as_mut(), &mut reached).await;
        assert!(consumer.paused_partitions().is_empty());
        drop(pausing);
        release.send(()).unwrap();
        retired(Arc::clone(operations)).await;
        assert_eq!(consumer.paused_partitions(), zero.to_vec());
        let other = next(cx, consumer).await;
        assert_eq!((other.partition, other.offset), (1, 0));

        let (mut reached, release) = park_control(operations);
        let mut resuming = Box::pin(consumer.resume_partitions(cx, &zero));
        witnessed(cx, resuming.as_mut(), &mut reached).await;
        drop(resuming);
        release.send(()).unwrap();
        retired(Arc::clone(operations)).await;
        assert!(consumer.paused_partitions().is_empty());

        // An older receipt resumed after a later native mutation cannot
        // publish its old state a second time.
        let (mut reached, release) = park_control(operations);
        let mut old_pause = Box::pin(consumer.pause_partitions(cx, &zero));
        witnessed(cx, old_pause.as_mut(), &mut reached).await;
        release.send(()).unwrap();
        retired(Arc::clone(operations)).await;
        consumer.resume_partitions(cx, &zero).await.unwrap();
        assert!(old_pause.await.unwrap().all_succeeded());
        assert!(consumer.paused_partitions().is_empty());
        consumer.pause_partitions(cx, &pair(1)).await.unwrap();
        let first = next(cx, consumer).await;
        assert_eq!((first.partition, first.offset), (0, 0));
    }

    async fn stale_control(cx: &Cx, consumer: &KafkaConsumer, operations: &Arc<BrokerOperations>) {
        let (published, mut reached) = crate::channel::oneshot::channel();
        let (release, await_release) = std::sync::mpsc::channel();
        *operations.after_rebalance_native.lock() = Some(BufferedRecordHook {
            published,
            release: await_release,
        });
        let assignments = [
            TopicPartitionOffset::new(TOPIC, 0, 1),
            TopicPartitionOffset::new(TOPIC, 1, 1),
        ];
        let generation = consumer.rebalance_generation();
        let mut rebalancing = Box::pin(consumer.rebalance(cx, &assignments));
        witnessed(cx, rebalancing.as_mut(), &mut reached).await;
        let (attempted, mut queued) = crate::channel::oneshot::channel();
        *operations.before_lock.lock() = Some(attempted);
        let zero = pair(0);
        let mut pausing = Box::pin(consumer.pause_partitions(cx, &zero));
        witnessed(cx, pausing.as_mut(), &mut queued).await;
        release.send(()).unwrap();
        rebalancing.await.unwrap();
        assert!(matches!(
            pausing.await,
            Err(KafkaError::Config(message)) if message.contains("assignment changed")
        ));
        assert_eq!(consumer.rebalance_generation(), generation + 1);
        assert!(consumer.paused_partitions().is_empty());
        let record = next(cx, consumer).await;
        assert_eq!(record.offset, 1);
    }

    async fn partial_errors(cx: &Cx, consumer: &KafkaConsumer) {
        // Public validation rejects unassigned inputs. This native seam
        // independently verifies the SDK's overall-success/per-entry-error
        // protocol, which the publication code must still account for. An
        // unknown topic is such an error. An unknown partition of a known
        // topic is none: librdkafka creates it and pauses it.
        let (native, operations) = consumer.broker_backend().unwrap();
        let state = Arc::clone(&consumer.state);
        let report = crate::runtime::spawn_blocking::spawn_blocking_on_thread(move || {
            let _lease = operations.lock();
            let requested = BTreeSet::from([
                (TOPIC.to_string(), 0),
                ("unknown-topic".to_string(), 0),
            ]);
            let report = native_control(&native, &requested, true).unwrap();
            publish_report(&mut state.lock(), &report);
            report
        })
        .await;
        assert!(!report.all_succeeded());
        assert!(report.partitions()[0].result().is_ok());
        assert!(report.partitions()[1].result().is_err());
        assert_eq!(consumer.paused_partitions(), pair(0).to_vec());
        let other = next(cx, consumer).await;
        assert_eq!((other.partition, other.offset), (1, 0));
        consumer.resume_partitions(cx, &pair(0)).await.unwrap();
    }

    async fn closing_control(cx: &Cx, consumer: &KafkaConsumer, operations: &Arc<BrokerOperations>) {
        let zero = pair(0);
        let (mut reached, release) = park_control(operations);
        let mut pausing = Box::pin(consumer.pause_partitions(cx, &zero));
        witnessed(cx, pausing.as_mut(), &mut reached).await;
        let (attempted, mut queued) = crate::channel::oneshot::channel();
        *operations.before_lock.lock() = Some(attempted);
        let mut closing = Box::pin(consumer.close(cx));
        witnessed(cx, closing.as_mut(), &mut queued).await;
        assert!(consumer.is_closed());
        drop(pausing);
        drop(closing);
        release.send(()).unwrap();
        retired(Arc::clone(operations)).await;
        assert!(consumer.paused_partitions().is_empty());
        assert!(consumer.pause_partitions(cx, &zero).await.is_err());
        // The enclosing scoped release must drain both abandoned native jobs.
    }

    fn journey(multithread: bool, scenario: Scenario) {
        let cluster = rdkafka::mocking::MockCluster::new(1).unwrap();
        cluster.create_topic(TOPIC, 2, 1).unwrap();
        fixture(&cluster.bootstrap_servers());
        let config = ConsumerConfig::new(vec![cluster.bootstrap_servers()], "pause-native-group")
            .force_real_kafka(true)
            .enable_auto_commit(false)
            .auto_offset_reset(AutoOffsetReset::Earliest)
            .session_timeout(Duration::from_secs(10))
            .with_property("group.protocol", "classic")
            .with_property("partition.assignment.strategy", "range");
        let builder = if multithread {
            RuntimeBuilder::new().worker_threads(2)
        } else {
            RuntimeBuilder::current_thread()
        };
        let runtime = builder.blocking_threads(1, 2).build().unwrap();
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on_with_cx(owner.clone(), async move {
            let enclosing = owner.open_child_region(ChildRegionSpec::inherit()).await.unwrap();
            let mut handle = KafkaConsumer::spawn_scoped(
                enclosing.cx(),
                config,
                BracketConfig::new(u32::MAX),
                move |cx, consumer| -> BracketUseFuture<'_, (), KafkaError> {
                    Box::pin(async move {
                        consumer.subscribe(&cx, &[TOPIC]).await.unwrap();
                        let _ = next(&cx, consumer).await;
                        assert_eq!(consumer.assigned_partitions().len(), 2);
                        consumer
                            .rebalance(&cx, &[
                                TopicPartitionOffset::new(TOPIC, 0, 0),
                                TopicPartitionOffset::new(TOPIC, 1, 0),
                            ])
                            .await
                            .unwrap();
                        let operations = consumer.broker_ops.as_ref().unwrap();
                        match scenario {
                            Scenario::RetainedProgress => retained_progress(&cx, consumer, operations).await,
                            Scenario::FallbackOrdering => fallback_ordering(&cx, consumer, operations).await,
                            Scenario::SeekAndRebalance => seek_and_rebalance(&cx, consumer, operations).await,
                            Scenario::DroppedControl => dropped_control(&cx, consumer, operations).await,
                            Scenario::StaleControl => stale_control(&cx, consumer, operations).await,
                            Scenario::PartialErrors => partial_errors(&cx, consumer).await,
                            Scenario::ClosingControl => closing_control(&cx, consumer, operations).await,
                        }
                        Outcome::Ok(())
                    })
                },
            )
            .unwrap();
            let report = handle.join().await.unwrap();
            assert!(matches!(report.usage.as_ref().unwrap().outcome, Outcome::Ok(())));
            assert!(matches!(report.release.as_ref().unwrap().outcome, Outcome::Ok(())));
            assert!(report.unreleased.is_none());
            enclosing.close().await.unwrap();
        });
        assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
        drop(runtime);
        drop(cluster);
    }

    fn run(scenario: Scenario) {
        for multithread in [false, true] {
            let (send, receive) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let result = std::panic::catch_unwind(|| journey(multithread, scenario));
                let _ = send.send(result);
            });
            let result = receive
                .recv_timeout(Duration::from_secs(60))
                .expect("native pause journey and owned teardown must finish");
            thread.join().unwrap();
            if let Err(panic) = result {
                std::panic::resume_unwind(panic);
            }
        }
    }

    #[test]
    fn native_pause_preserves_abandoned_delivery_and_other_partition_progress() {
        run(Scenario::RetainedProgress);
    }

    #[test]
    fn native_pause_capacity_fallback_preserves_same_partition_delivery_order() {
        run(Scenario::FallbackOrdering);
    }

    #[test]
    fn native_pause_seek_and_rebalance_preserve_pause_and_retire_old_delivery() {
        run(Scenario::SeekAndRebalance);
    }

    #[test]
    fn native_partition_control_publishes_after_waiter_drop_and_never_replays_publication() {
        run(Scenario::DroppedControl);
    }

    #[test]
    fn native_partition_control_refuses_queued_stale_ownership() {
        run(Scenario::StaleControl);
    }

    #[test]
    fn native_partition_control_reports_partial_errors_and_preserves_successes() {
        run(Scenario::PartialErrors);
    }

    #[test]
    fn native_partition_control_close_retires_abandoned_effects() {
        run(Scenario::ClosingControl);
    }
}
