//! Nested `scope!`, and a child region that ends before its parent.
//!
//! `scope!` binds the region that a `Cx` belongs to. A `scope!` inside another
//! one on the same `cx` therefore means the same region and can only tighten
//! the budget. `Cx::open_child_region` makes a region of its own. Closing it
//! cancels the tasks in it and waits for their cleanup; tasks outside go on.
#![allow(missing_docs)]

#[cfg(feature = "proc-macros")]
#[asupersync::main]
async fn main(cx: &asupersync::Cx) {
    use asupersync::channel::oneshot;
    use asupersync::cx::ChildRegionSpec;
    use asupersync::{Budget, scope};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (go, mut signal) = oneshot::channel::<()>();
    let (ready, mut started) = oneshot::channel::<()>();
    // Nothing is ever sent here, so only cancellation ends the wait.
    let (_silent, mut never) = oneshot::channel::<()>();
    let cleaned_up = Arc::new(AtomicBool::new(false));
    let cleaning = Arc::clone(&cleaned_up);

    let answer = scope!(cx, "outer", {
        let outer = scope.region_id();
        scope!(cx, budget: Budget::with_deadline_at_secs(5), {
            assert_eq!(scope.region_id(), outer, "the same region");
            assert!(scope.budget().deadline.is_some(), "with a deadline");
        });

        let mut outside = cx
            .spawn(move |cx| async move { signal.recv(&cx).await.map(|()| 42) })
            .expect("the outer region admits a task");

        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("open a child region");
        scope!(child.cx(), {
            assert_ne!(scope.region_id(), outer, "a region of its own");
        });
        let _inside = child
            .cx()
            .spawn(move |cx| async move {
                let _ = ready.send(&cx, ());
                let _ = never.recv(&cx).await;
                cleaning.store(true, Ordering::SeqCst);
            })
            .expect("the child region admits a task");
        started.recv(cx).await.expect("the inner task runs");
        assert!(!cleaned_up.load(Ordering::SeqCst));

        child.close().await.expect("the child region closes");
        assert!(
            cleaned_up.load(Ordering::SeqCst),
            "closing waited for the inner task's cleanup"
        );

        go.send(cx, ()).expect("the outer task still waits");
        outside.join(cx).await.expect("the outer task ends")
    });

    assert_eq!(answer, Ok(42));
    println!("the child region was cancelled and drained; the task outside it returned 42");
}

#[cfg(not(feature = "proc-macros"))]
fn main() {}
