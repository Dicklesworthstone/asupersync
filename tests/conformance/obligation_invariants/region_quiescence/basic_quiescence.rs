//! A close waits for a cleanup that still holds something, and only for what its region holds.

use super::super::{on_native, on_record, open_region, until_cancelled};
use asupersync::Cx;
use asupersync::channel::{ack, oneshot};
use asupersync::cx::{ChildRegion, ChildRegionError};
use asupersync::record::ObligationKind;
use asupersync::runtime::{Runtime, yield_now};
use asupersync::sync::Semaphore;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A cleanup that the test holds up: it reports that it has begun and then waits for its release.
#[derive(Clone, Default)]
struct Cleanup {
    begun: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

impl Cleanup {
    async fn run(&self, task: &Cx) {
        until_cancelled(task).await;
        self.begun.store(true, Ordering::Release);
        while !self.released.load(Ordering::Acquire) {
            yield_now().await;
        }
    }

    /// Closes `region` while the cleanup holds one obligation of `kind`, and releases it only after
    /// the close has been seen waiting.
    async fn holds_up(&self, region: ChildRegion, runtime: &Runtime, kind: ObligationKind) {
        let mut closing = Box::pin(region.close());
        while !self.begun.load(Ordering::Acquire) {
            assert_waits(closing.as_mut()).await;
        }
        for _ in 0..200 {
            assert_waits(closing.as_mut()).await;
        }
        let record = on_record(runtime, kind);
        assert_eq!((record.live, record.leaked), (1, 0), "{record:?}");

        self.released.store(true, Ordering::Release);
        closing.await.expect("close the region");
        let record = on_record(runtime, kind);
        assert_eq!(
            (record.live, record.committed, record.aborted, record.leaked),
            (0, 1, 0, 0),
            "{record:?}"
        );
    }
}

async fn assert_waits(closing: Pin<&mut impl Future<Output = Result<(), ChildRegionError>>>) {
    let ended = futures_lite::future::poll_once(closing).await;
    assert!(ended.is_none(), "the close did not wait: {ended:?}");
    yield_now().await;
}

#[test]
fn close_waits_for_a_permit_held_in_the_region_or_in_a_child_of_it() {
    for in_a_child in [false, true] {
        on_native(async |cx, runtime| {
            let units = Arc::new(Semaphore::new(1));
            let region = open_region(&cx).await;
            let child = if in_a_child {
                Some(open_region(region.cx()).await)
            } else {
                None
            };
            let cleanup = Cleanup::default();
            let (holding, mut held) = oneshot::channel::<()>();
            let _holder = child
                .as_ref()
                .unwrap_or(&region)
                .cx()
                .spawn({
                    let (units, cleanup) = (Arc::clone(&units), cleanup.clone());
                    move |task| async move {
                        let _unit = units.acquire(&task, 1).await.expect("take the only unit");
                        holding.send_blocking(()).expect("the test waits for this");
                        cleanup.run(&task).await;
                    }
                })
                .expect("spawn the holder");
            held.recv(&cx).await.expect("the holder has its unit");

            cleanup
                .holds_up(region, runtime, ObligationKind::SemaphorePermit)
                .await;
            assert_eq!(units.available_permits(), 1);
        });
    }
}

/// The first region closes although the delivery is still open. The second one has to wait for it.
#[test]
fn a_delivery_handed_to_another_region_holds_up_only_that_region() {
    on_native(async |cx, runtime| {
        let (jobs, inbox) = ack::channel::<u8>(1);
        let first = open_region(&cx).await;
        let second = open_region(&cx).await;
        let cleanup = Cleanup::default();
        let (offer, mut offered) = oneshot::channel::<Cx>();
        let (hand_over, mut handed_over) = oneshot::channel::<ack::Delivery<u8>>();
        let (holding, mut held) = oneshot::channel::<()>();
        let _taker = second
            .cx()
            .spawn({
                let cleanup = cleanup.clone();
                move |task| async move {
                    offer.send_blocking(task.clone()).expect("the giver waits");
                    let job = handed_over
                        .recv(&task)
                        .await
                        .expect("the giver hands it over");
                    holding.send_blocking(()).expect("the test waits for this");
                    cleanup.run(&task).await;
                    assert_eq!(job.ack(), 23);
                }
            })
            .expect("spawn the taker");
        let _giver = first
            .cx()
            .spawn({
                let (jobs, inbox) = (jobs.clone(), inbox.clone());
                move |task| async move {
                    let taker = offered.recv(&task).await.expect("the taker offers itself");
                    jobs.try_send(&task, 23).expect("queue one job");
                    let job = inbox.recv_with_ack(&task).await.expect("take the job");
                    let job = job.try_transfer(&taker).expect("the taker is alive");
                    hand_over.send_blocking(job).expect("the taker waits");
                }
            })
            .expect("spawn the giver");
        held.recv(&cx).await.expect("the taker has the job");

        first.close().await.expect("close the first region");
        assert_eq!(jobs.stats().in_flight, 1, "the delivery is still open");
        cleanup.holds_up(second, runtime, ObligationKind::Ack).await;
        assert_eq!(jobs.stats().unfinished(), 0);
    });
}
