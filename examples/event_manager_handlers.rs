//! Event manager: independent handlers for the same stream of events.
//!
//! Every handler runs in its own supervised task with its own mailbox. When one
//! fails, only that one is restarted; the others and the waiting events stay.
//! Run with `cargo run --example event_manager_handlers`.

use asupersync::spork::event_manager::{
    EventBackpressure, EventHandler, EventHandlerConfig, EventHandlerFuture, EventManager,
    EventManagerConfig, EventStatus,
};
use asupersync::supervision::{BackoffStrategy, SupervisionConfig};
use asupersync::{Cx, Outcome, main};
use std::time::Duration;

/// Accepts order amounts up to a limit, and fails on a larger one.
struct OrderCheck {
    limit: u64,
}

impl EventHandler<u64> for OrderCheck {
    type Error = &'static str;

    fn handle_event<'a>(
        &'a mut self,
        cx: &'a Cx,
        amount: &'a u64,
    ) -> EventHandlerFuture<'a, Self::Error> {
        Box::pin(async move {
            if *amount > self.limit {
                return Outcome::Err("amount above the limit");
            }
            cx.trace("order accepted");
            Outcome::Ok(())
        })
    }
}

#[main]
async fn main(cx: &Cx) {
    // At most 4 handlers, 8 waiting events for each and 8 notifications under way.
    let mut manager: EventManager<u64, &'static str> =
        EventManager::open(cx, EventManagerConfig::new(4, 8, 8))
            .await
            .expect("open the event manager");

    // A failed handler may restart three times a minute, without a pause.
    let policy = EventHandlerConfig::new(
        SupervisionConfig::new(3, Duration::from_secs(60)).with_backoff(BackoffStrategy::None),
    );
    for (name, limit) in [("statistics", u64::MAX), ("fraud-check", 1_000)] {
        manager
            .add_handler(cx, name, policy.clone(), move |_, _| OrderCheck { limit })
            .await
            .expect("add the handler")
            .ready(cx)
            .await
            .expect("the handler started");
    }

    // `sync_notify` waits until every handler has dealt with the event;
    // `notify` returns as soon as every mailbox has taken it.
    let events = manager.emitter();
    let mut seen = Vec::new();
    for amount in [40, 5_000, 60] {
        let report = events
            .sync_notify(cx, amount, EventBackpressure::Wait)
            .await
            .expect("notify");
        for recipient in &report.recipients {
            let generation = recipient.generation.expect("a handler answered").number;
            println!(
                "{amount}: {} (generation {generation}) {:?}",
                recipient.handler.name(),
                recipient.status
            );
            seen.push((recipient.status, generation));
        }
    }
    assert_eq!(
        seen,
        [
            (EventStatus::Handled, 1),
            (EventStatus::Handled, 1),
            (EventStatus::Handled, 1),
            (EventStatus::Failed, 1),
            (EventStatus::Handled, 1),
            (EventStatus::Handled, 2),
        ]
    );

    let report = manager.shutdown().await;
    assert!(report.close.is_ok(), "{:?}", report.close);
}
