//! Loom model of the close and admission handshake of `KafkaProducer`
//! (`close` and `begin_operation` in `src/messaging/kafka.rs`, GH #120).
//!
//! `close` stores `closed`, then reads `active_ops`. An operation adds one to
//! `active_ops`, then reads `closed`. Unless each side sees the other's write,
//! close returns while an operation is admitted on the closed producer. The
//! model repeats the two functions' atomic accesses in order, with and without
//! the SeqCst fences that `src` has. It does not run `KafkaProducer` itself.
//!
//! The planted case records its outcome instead of panicking: a panic inside a
//! loom model can abort the whole test process.
//!
//! Run with: cargo test --test kafka_close_loom --features loom-tests

#![cfg(feature = "loom-tests")]

use std::collections::HashSet;

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use loom::thread;

struct Producer {
    closed: AtomicBool,
    active_ops: AtomicUsize,
    fenced: bool,
}

impl Producer {
    /// `close`: true when it finds no operation in progress, so it returns.
    fn close_finds_idle(&self) -> bool {
        self.closed.store(true, Ordering::Release);
        if self.fenced {
            fence(Ordering::SeqCst);
        }
        self.active_ops.load(Ordering::Acquire) == 0
    }

    /// One pass of `begin_operation`: true when the operation is admitted.
    fn begin_operation(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.active_ops.fetch_add(1, Ordering::AcqRel);
        if self.fenced {
            fence(Ordering::SeqCst);
        }
        if !self.closed.load(Ordering::Acquire) {
            return true;
        }
        self.active_ops.fetch_sub(1, Ordering::AcqRel);
        false
    }
}

/// Every (close found idle, operation admitted) pair that loom reaches.
fn outcomes(fenced: bool) -> HashSet<(bool, bool)> {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(HashSet::new()));
    let record = std::sync::Arc::clone(&seen);
    loom::model(move || {
        let producer = Arc::new(Producer {
            closed: AtomicBool::new(false),
            active_ops: AtomicUsize::new(0),
            fenced,
        });
        let operation = {
            let producer = Arc::clone(&producer);
            thread::spawn(move || producer.begin_operation())
        };
        let idle = producer.close_finds_idle();
        let admitted = operation.join().unwrap();
        record.lock().unwrap().insert((idle, admitted));
    });
    let reached = seen.lock().unwrap();
    reached.clone()
}

#[test]
fn without_the_fences_close_can_return_while_an_operation_is_admitted() {
    let seen = outcomes(false);
    assert!(seen.contains(&(true, true)), "{seen:?}");
}

#[test]
fn with_the_fences_close_and_an_operation_never_miss_each_other() {
    let seen = outcomes(true);
    assert!(!seen.contains(&(true, true)), "{seen:?}");
    // Either side can still go first, so the model is not vacuous.
    assert!(seen.contains(&(true, false)), "{seen:?}");
    assert!(seen.contains(&(false, true)), "{seen:?}");
}
