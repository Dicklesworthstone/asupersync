use super::*;

#[test]
fn hello_and_chain_bind_nonce_and_limits() {
    let hello = Hello {
        nonce: [7; 32],
        epoch_bytes: 8,
        max_bytes: 50,
    };
    assert_eq!(
        Hello::decode(&hello.encode()).unwrap().prefix(),
        hello.prefix()
    );
    for other in [
        Hello {
            nonce: [8; 32],
            epoch_bytes: 8,
            max_bytes: 50,
        },
        Hello {
            nonce: [7; 32],
            epoch_bytes: 7,
            max_bytes: 50,
        },
        Hello {
            nonce: [7; 32],
            epoch_bytes: 8,
            max_bytes: 49,
        },
    ] {
        assert_ne!(hello.prefix().chain, other.prefix().chain);
    }
    assert!(Hello::decode(&[0; HELLO_BYTES]).is_err());
    let mut trailing = hello.encode();
    trailing.push(0);
    assert!(Hello::decode(&trailing).is_err());
}

#[test]
fn epoch_rejects_corruption_replay_reordering_and_truncation() {
    let prefix = Hello {
        nonce: [1; 32],
        epoch_bytes: 8,
        max_bytes: 50,
    }
    .prefix();
    let epoch = encode_epoch(&prefix, b"verified");
    let next = advance(&prefix, &epoch, 8, 50).unwrap();
    assert_eq!((next.epochs, next.bytes), (1, 8));
    assert!(advance(&next, &epoch, 8, 50).is_err());
    for index in 0..epoch.len() {
        let mut broken = epoch.clone();
        broken[index] ^= 1;
        assert!(advance(&prefix, &broken, 8, 50).is_err(), "byte {index}");
    }
    for end in 0..epoch.len() {
        assert!(advance(&prefix, &epoch[..end], 8, 50).is_err());
    }
}

#[test]
fn epoch_enforces_limits_and_checked_counters() {
    let mut prefix = Hello {
        nonce: [1; 32],
        epoch_bytes: 8,
        max_bytes: 50,
    }
    .prefix();
    assert!(advance(&prefix, &encode_epoch(&prefix, b""), 8, 50).is_err());
    assert!(advance(&prefix, &encode_epoch(&prefix, b"123"), 2, 50).is_err());
    assert!(matches!(
        advance(&prefix, &encode_epoch(&prefix, b"123"), 8, 2),
        Err(LiveStreamError::TooLarge(2))
    ));
    prefix.bytes = u64::MAX;
    assert!(advance(&prefix, &encode_epoch(&prefix, b"x"), 8, u64::MAX).is_err());
    prefix.bytes = 0;
    prefix.epochs = u64::MAX;
    assert!(advance(&prefix, &encode_epoch(&prefix, b"x"), 8, 50).is_err());
}

#[test]
fn admission_is_shared_and_released_without_wrapping() {
    let admission = Arc::new(Admission {
        active: AtomicUsize::new(0),
        capacity: 1,
    });
    let permit = admission.reserve().unwrap();
    assert!(matches!(
        Arc::clone(&admission).reserve(),
        Err(LiveStreamError::Capacity)
    ));
    drop(permit);
    assert!(admission.reserve().is_ok());
    assert_eq!(admission.active.load(Ordering::Relaxed), 0);
}

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled")
}

/// A cancellation can arrive after `bounded` has looked for one. Then the socket sees it first.
#[test]
fn a_cancellation_that_a_socket_sees_first_keeps_its_reason() {
    let reason = CancelReason::user("the sender gives up");
    let fails_with = |error: LiveStreamError, cancel: bool| {
        let cx = Cx::for_testing();
        let mut error = Some(error);
        futures_lite::future::block_on(bounded::<(), _>(
            &cx,
            Duration::from_secs(5),
            "read",
            poll_fn(|_| {
                if cancel {
                    cx.cancel_with_reason(reason.clone());
                }
                Poll::Ready(Err(error.take().expect("polled once")))
            }),
        ))
        .expect_err("the operation failed")
    };
    for error in [
        LiveStreamError::Io(interrupted()),
        LiveStreamError::Tls(TlsError::Io(interrupted())),
    ] {
        let ended = fails_with(error, true);
        assert!(
            matches!(&ended, LiveStreamError::Cancelled(Some(actual)) if *actual == reason),
            "{ended:?}"
        );
    }
    // Nothing else is taken for the cancellation.
    for (kind, cancel) in [
        (io::ErrorKind::Interrupted, false),
        (io::ErrorKind::ConnectionReset, true),
    ] {
        let ended = fails_with(LiveStreamError::Io(kind.into()), cancel);
        assert!(
            matches!(&ended, LiveStreamError::Io(error) if error.kind() == kind),
            "{ended:?}"
        );
    }
}

/// A commit that fails with `Interrupted` while its task is cancelled has ended all the same.
#[test]
fn a_commit_that_fails_during_a_cancellation_is_not_polled_again() {
    struct Cancelling {
        cx: Cx,
        commits: usize,
    }
    impl AsyncWrite for Cancelling {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl commit::LiveStreamCommitSink for Cancelling {
        fn poll_commit(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &LiveStreamReceipt,
        ) -> Poll<io::Result<()>> {
            self.commits += 1;
            self.cx
                .cancel_with_reason(CancelReason::user("during the commit"));
            Poll::Ready(Err(interrupted()))
        }
    }

    let cx = Cx::for_testing();
    let mut sink = Cancelling {
        cx: cx.clone(),
        commits: 0,
    };
    let receipt = LiveStreamReceipt {
        prefix: Hello {
            nonce: [1; 32],
            epoch_bytes: 8,
            max_bytes: 50,
        }
        .prefix(),
        source_sha256: [0; 32],
    };
    let ended = futures_lite::future::block_on(commit::finish(
        &cx,
        Duration::from_secs(5),
        &mut sink,
        &receipt,
    ))
    .expect_err("the commit failed");
    let LiveStreamError::Commit(error) = &ended else {
        panic!("{ended:?}");
    };
    assert!(
        matches!(&**error, commit::LiveStreamCommitError::Unconfirmed { interruption: None, source, .. } if source.kind() == io::ErrorKind::Interrupted),
        "{ended:?}"
    );
    assert_eq!(sink.commits, 1);
}
