//! What a task of a closing region holds is settled when the close returns, and what it guarded can
//! be used again.

use super::super::{on_native, on_record, open_region, until_cancelled};
use asupersync::channel::{ack, mpsc, oneshot};
use asupersync::record::ObligationKind;
use asupersync::runtime::yield_now;
use asupersync::sync::{GenericPool, Pool, PoolConfig, PoolError, Semaphore};
use std::sync::Arc;

#[test]
fn every_kind_held_in_a_closing_region_is_settled_when_close_returns() {
    const KINDS: [ObligationKind; 4] = [
        ObligationKind::SendPermit,
        ObligationKind::SemaphorePermit,
        ObligationKind::Lease,
        ObligationKind::Ack,
    ];
    on_native(async |cx, runtime| {
        let (slots, _arrivals) = mpsc::channel::<u8>(1);
        let units = Arc::new(Semaphore::new(1));
        let pool = Arc::new(GenericPool::new(
            || async { Ok::<_, PoolError>(7_u8) },
            PoolConfig::with_max_size(1),
        ));
        let (jobs, inbox) = ack::channel::<u8>(1);

        let region = open_region(&cx).await;
        let (holding, mut held) = oneshot::channel::<()>();
        let _holder = region
            .cx()
            .spawn({
                let (slots, units, pool) = (slots.clone(), Arc::clone(&units), Arc::clone(&pool));
                let (jobs, inbox) = (jobs.clone(), inbox.clone());
                move |task| async move {
                    let _slot = slots.reserve(&task).await.expect("reserve the only slot");
                    let _unit = units.acquire(&task, 1).await.expect("take the only unit");
                    let _lease = pool.acquire_checked(&task).await.expect("lease the value");
                    jobs.try_send(&task, 41).expect("queue one job");
                    let _job = inbox.recv_with_ack(&task).await.expect("take the job");
                    holding.send_blocking(()).expect("the test waits for this");
                    // Nobody sends here, so only the close of the region ends this task.
                    let (_never, mut gate) = oneshot::channel::<()>();
                    let _ = gate.recv(&task).await;
                }
            })
            .expect("spawn the holder");
        held.recv(&cx).await.expect("the holder has all four");
        // A reservation reaches the record when a worker applies it.
        while KINDS.iter().any(|kind| on_record(runtime, *kind).live != 1) {
            yield_now().await;
        }

        region.close().await.expect("close the region");
        for kind in KINDS {
            let record = on_record(runtime, kind);
            assert_eq!((record.live, record.leaked), (0, 0), "{kind:?}: {record:?}");
            assert_eq!(
                record.committed + record.aborted,
                record.reserved,
                "{kind:?}: {record:?}"
            );
        }
        assert!(slots.try_reserve().is_ok(), "the slot is free again");
        assert_eq!(units.available_permits(), 1, "the unit is back");
        let stats = pool.stats();
        assert_eq!((stats.active, stats.idle), (0, 1), "the value is back");
        let queue = jobs.stats();
        assert_eq!((queue.in_flight, queue.queued), (0, 1), "the job is back");
    });
}

#[test]
fn a_permit_sent_while_its_region_closes_delivers_its_message() {
    on_native(async |cx, runtime| {
        let (slots, mut arrivals) = mpsc::channel::<u8>(1);
        let region = open_region(&cx).await;
        let (holding, mut held) = oneshot::channel::<()>();
        let _holder = region
            .cx()
            .spawn(move |task| async move {
                let slot = slots.reserve(&task).await.expect("reserve the only slot");
                holding.send_blocking(()).expect("the test waits for this");
                until_cancelled(&task).await;
                slot.try_send(17).expect("the receiver is open");
            })
            .expect("spawn the holder");
        held.recv(&cx).await.expect("the holder has its slot");

        region.close().await.expect("close the region");
        let record = on_record(runtime, ObligationKind::SendPermit);
        assert_eq!(
            (record.live, record.committed, record.aborted, record.leaked),
            (0, 1, 0, 0),
            "{record:?}"
        );
        assert_eq!(arrivals.try_recv(), Ok(17));
    });
}
