//! One publication at a time into one destination.
//!
//! A verified transfer replaces the files of its destination one after the other. Two transfers
//! into the same name must not mix their files, so each waits here for its turn before it looks
//! at the destination for the last time, and keeps the turn until its last change. This holds
//! for all transports and listeners of the process together, not for other processes.

use crate::cx::Cx;
use crate::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Weak};

/// The destinations that a transfer publishes into now, or waits for.
static TURNS: LazyLock<Mutex<HashMap<PathBuf, Weak<Semaphore>>>> = LazyLock::new(Mutex::default);

/// Waits until no other transfer publishes into `root_name` below `dest_dir`. The turn ends when
/// the permit is dropped. The only error is the cancellation of `cx`.
pub(crate) async fn begin(
    cx: &Cx,
    dest_dir: &Path,
    root_name: &str,
) -> Result<OwnedSemaphorePermit, AcquireError> {
    let dest_dir = crate::fs::canonicalize(dest_dir)
        .await
        .unwrap_or_else(|_| dest_dir.to_path_buf());
    // Names that differ only in case are one file on most macOS and Windows volumes.
    let destination = dest_dir.join(root_name.to_lowercase());
    let turn = {
        let mut turns = TURNS.lock();
        let turn = turns.get(&destination).and_then(Weak::upgrade);
        turn.unwrap_or_else(|| {
            turns.retain(|_, turn| turn.strong_count() > 0);
            let turn = Arc::new(Semaphore::new(1));
            turns.insert(destination, Arc::downgrade(&turn));
            turn
        })
    };
    OwnedSemaphorePermit::acquire(turn, cx, 1).await
}

/// How many transfers publish into `root_name` below `dest_dir` now, or wait for it. `root_name`
/// is in lower case.
#[cfg(test)]
pub(crate) fn turns_wanted(dest_dir: &Path, root_name: &str) -> usize {
    let dest_dir = std::fs::canonicalize(dest_dir).expect("destination");
    let turns = TURNS.lock();
    turns
        .get(&dest_dir.join(root_name))
        .map_or(0, Weak::strong_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::run_test_with_cx;
    use futures_lite::future::poll_once;

    #[test]
    fn a_destination_has_one_publication_at_a_time() {
        run_test_with_cx(|cx| async move {
            let inbox = tempfile::tempdir().expect("inbox");
            let first = begin(&cx, inbox.path(), "tree").await.expect("first turn");
            // Neither another name nor another inbox has to wait.
            let elsewhere = tempfile::tempdir().expect("second inbox");
            drop(begin(&cx, inbox.path(), "other").await.expect("other name"));
            drop(
                begin(&cx, elsewhere.path(), "tree")
                    .await
                    .expect("other inbox"),
            );

            let mut second = std::pin::pin!(begin(&cx, inbox.path(), "Tree"));
            assert!(
                poll_until_parked(second.as_mut()).await.is_none(),
                "a second transfer publishes into a destination that is not finished"
            );
            assert_eq!(turns_wanted(inbox.path(), "tree"), 2);
            drop(first);
            drop(second.await.expect("second turn"));
            assert_eq!(turns_wanted(inbox.path(), "tree"), 0);
        });
    }

    #[test]
    fn a_cancelled_transfer_gives_up_its_place() {
        run_test_with_cx(|cx| async move {
            let inbox = tempfile::tempdir().expect("inbox");
            let first = begin(&cx, inbox.path(), "tree").await.expect("first turn");
            let cancelled = Cx::for_testing();
            let mut waiting = std::pin::pin!(begin(&cancelled, inbox.path(), "tree"));
            assert!(poll_until_parked(waiting.as_mut()).await.is_none());
            cancelled.cancel_with(crate::types::CancelKind::User, None);
            assert_eq!(waiting.await.map(drop), Err(AcquireError::Cancelled));
            drop(first);
            drop(begin(&cx, inbox.path(), "tree").await.expect("next turn"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn two_paths_to_one_inbox_are_one_destination() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().expect("root");
            let (inbox, link) = (root.path().join("inbox"), root.path().join("link"));
            std::fs::create_dir(&inbox).expect("create the inbox");
            std::os::unix::fs::symlink(&inbox, &link).expect("link to the inbox");
            let first = begin(&cx, &inbox, "file").await.expect("first turn");
            let mut second = std::pin::pin!(begin(&cx, &link, "file"));
            assert!(poll_until_parked(second.as_mut()).await.is_none());
            drop(first);
            drop(second.await.expect("second turn"));
        });
    }

    /// Polls `turn` long enough for its look at the file system to be over.
    async fn poll_until_parked<T>(
        mut turn: std::pin::Pin<&mut impl Future<Output = T>>,
    ) -> Option<T> {
        for _ in 0..50 {
            if let Some(result) = poll_once(turn.as_mut()).await {
                return Some(result);
            }
            crate::time::sleep(crate::time::wall_now(), std::time::Duration::from_millis(2)).await;
        }
        None
    }
}
