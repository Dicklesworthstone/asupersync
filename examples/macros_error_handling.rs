//! Errors with `join!` and with spawned tasks.
//!
//! `join!` always runs every branch to its end and returns every result, so an
//! error in one branch does not stop another. A spawned task has two layers of
//! result: the outer one says how the task ended, the inner one is what its
//! code returned. A panic stays in the outer layer and does not reach the
//! caller by itself.
#![allow(missing_docs)]

#[cfg(feature = "proc-macros")]
async fn broken() -> u32 {
    panic!("a bug")
}

#[cfg(feature = "proc-macros")]
#[asupersync::main]
async fn main(cx: &asupersync::Cx) {
    use asupersync::join;
    use asupersync::runtime::JoinError;

    let (seven, word) = join!(async { "7".parse::<i32>() }, async {
        "seven".parse::<i32>()
    });
    assert_eq!(seven, Ok(7));
    let error = word.expect_err("a word is no number");
    println!("join!: 7 is a number; seven is not: {error}");

    let mut refuses = cx
        .spawn(|_| async { Err::<(), _>("no such user") })
        .expect("spawn a task that returns an error");
    let returned = refuses.join(cx).await.expect("the task itself ended well");
    assert_eq!(returned, Err("no such user"));
    println!("a task returned an error: no such user");

    let mut breaks = cx.spawn(|_| broken()).expect("spawn a task that panics");
    match breaks.join(cx).await {
        Err(JoinError::Panicked(panic)) => println!("a task panicked: {}", panic.message()),
        ended => panic!("expected the panic of the task, got {ended:?}"),
    }
}

#[cfg(not(feature = "proc-macros"))]
fn main() {}
