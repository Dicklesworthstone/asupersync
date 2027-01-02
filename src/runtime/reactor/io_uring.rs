//! io_uring-based reactor implementation (Linux/Android only, feature-gated).
//!
//! This reactor uses io_uring's PollAdd opcode to provide readiness notifications.
//! Registrations are one-shot by default, matching the epoll and kqueue backends:
//! higher layers re-arm with `modify` after they observe `WouldBlock`. A persistent
//! `EDGE_TRIGGERED` registration is one multishot poll (Linux 5.13+), like `EPOLLET`.
//!
//! This file carries both the real Linux/Android `io-uring` backend and the cfg-off
//! fallback contract. In the live `runtime::reactor` export graph,
//! `IoUringReactor` is re-exported only on Linux/Android builds. When the `io-uring`
//! feature is disabled on Linux/Android, the exported symbol intentionally returns
//! `Unsupported` from construction and every reactor operation, while
//! `create_reactor()` falls back to `EpollReactor`.
//!
//! NOTE: This module uses unsafe to submit SQEs and manage eventfd FDs.
//! The safety invariants are documented inline.

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "io-uring"))]
mod imp {
    #![allow(unsafe_code)]
    #![allow(clippy::significant_drop_tightening)]
    #![allow(clippy::significant_drop_in_scrutinee)]
    #![allow(clippy::cast_sign_loss)]

    use super::super::{
        Event, Events, Interest, IoUringCapability, IoUringCapabilityPolicy, IoUringProbeOutcome,
        Reactor, Source, Token,
    };
    use crate::sync::pl::Mutex;
    use io_uring::{IoUring, Probe, cqueue, opcode, squeue, types};
    use smallvec::SmallVec;
    use std::collections::{BTreeMap, HashMap, VecDeque};
    use std::io::{self, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::ptr::NonNull;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
    use std::time::Duration;

    const DEFAULT_ENTRIES: u32 = 256;

    /// Runs `work`, which opens a ring, on a thread that ends before this
    /// returns, or on this one if the system refuses another thread.
    ///
    /// The kernel attaches a thread to every ring it opens or submits to. Some
    /// time after a ring is closed, it interrupts the attached threads that
    /// still run. A thread that only builds a runtime, or whose registration
    /// makes the reactor probe the kernel, must not get that interruption in a
    /// blocking read of its own (asupersync-2mc31r). A thread that has ended is
    /// attached to no ring.
    fn on_passing_thread<T: Send + 'static>(work: fn() -> T) -> T {
        std::thread::Builder::new()
            .name("asupersync-ring".to_owned())
            .spawn(work)
            .map_or_else(
                |_| work(),
                |thread| match thread.join() {
                    Ok(result) => result,
                    Err(panic) => std::panic::resume_unwind(panic),
                },
            )
    }

    fn classify_probe_error(error: &io::Error) -> IoUringProbeOutcome {
        match error.raw_os_error() {
            Some(code)
                if code == libc::EINVAL || code == libc::ENOSYS || code == libc::EOPNOTSUPP =>
            {
                IoUringProbeOutcome::Unsupported
            }
            Some(code) if code == libc::EPERM || code == libc::EACCES => {
                IoUringProbeOutcome::Permission
            }
            Some(code)
                if code == libc::ENOMEM
                    || code == libc::ENOSPC
                    || code == libc::EMFILE
                    || code == libc::ENFILE
                    || code == libc::EAGAIN =>
            {
                IoUringProbeOutcome::Resource
            }
            _ => IoUringProbeOutcome::Error,
        }
    }

    fn classify_probe_completion(
        user_data: u64,
        result: i32,
        expected_user_data: u64,
        expected_len: i32,
    ) -> IoUringProbeOutcome {
        if user_data != expected_user_data {
            return IoUringProbeOutcome::Error;
        }
        if result < 0 {
            return result
                .checked_neg()
                .map_or(IoUringProbeOutcome::Error, |errno| {
                    classify_probe_error(&io::Error::from_raw_os_error(errno))
                });
        }
        if result != expected_len {
            return IoUringProbeOutcome::Error;
        }
        IoUringProbeOutcome::Supported
    }

    fn push_probe_entry(
        ring: &mut IoUring,
        entry: &squeue::Entry,
    ) -> Result<(), IoUringProbeOutcome> {
        // SAFETY: callers keep every descriptor and buffer referenced by
        // `entry` live until they consume its terminal completion.
        if unsafe { ring.submission().push(entry) }.is_err() {
            return Err(IoUringProbeOutcome::Resource);
        }
        Ok(())
    }

    fn wait_probe_completion(ring: &mut IoUring) -> Result<(u64, i32, u32), IoUringProbeOutcome> {
        if let Err(error) = ring.submit_and_wait(1) {
            return Err(classify_probe_error(&error));
        }
        let Some(completion) = ring.completion().next() else {
            return Err(IoUringProbeOutcome::Error);
        };
        Ok((
            completion.user_data(),
            completion.result(),
            completion.flags(),
        ))
    }

    fn own_accepted_fd(result: i32) -> Result<OwnedFd, IoUringProbeOutcome> {
        if result < 0 {
            return Err(result
                .checked_neg()
                .map_or(IoUringProbeOutcome::Error, |errno| {
                    classify_probe_error(&io::Error::from_raw_os_error(errno))
                }));
        }
        // SAFETY: a successful accept completion returns a new descriptor
        // owned by the caller. Wrapping it immediately gives every later
        // validation and early-return path exactly one closing owner.
        Ok(unsafe { OwnedFd::from_raw_fd(result) })
    }

    struct MappedProbeBufRing {
        base: NonNull<types::BufRingEntry>,
        allocation_len: usize,
        ring_entries: u16,
        tail: u16,
    }

    impl MappedProbeBufRing {
        fn new(ring_entries: u16) -> Result<Self, IoUringProbeOutcome> {
            if ring_entries == 0 || !ring_entries.is_power_of_two() || ring_entries > 32_768 {
                return Err(IoUringProbeOutcome::Error);
            }
            let allocation_len = size_of::<types::BufRingEntry>()
                .checked_mul(usize::from(ring_entries))
                .ok_or(IoUringProbeOutcome::Resource)?;
            // SAFETY: mmap creates a zeroed, page-aligned private allocation.
            // `Self` exclusively owns it until `Drop`, and the probe declares
            // this owner before its ring so the ring always releases the
            // kernel registration before this mapping is removed.
            let mapping = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    allocation_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if mapping == libc::MAP_FAILED {
                return Err(classify_probe_error(&io::Error::last_os_error()));
            }
            let Some(base) = NonNull::new(mapping.cast::<types::BufRingEntry>()) else {
                // SAFETY: `mapping` is the live allocation returned above.
                let _ = unsafe { libc::munmap(mapping, allocation_len) };
                return Err(IoUringProbeOutcome::Error);
            };
            Ok(Self {
                base,
                allocation_len,
                ring_entries,
                tail: 0,
            })
        }

        fn registration_addr(&self) -> u64 {
            u64::try_from(self.base.as_ptr().addr())
                .expect("pointer address must fit the io_uring u64 ABI")
        }

        fn ring_entries(&self) -> u16 {
            self.ring_entries
        }

        fn return_buffer(&mut self, buffer: &mut [u8], buffer_id: u16) {
            let index = usize::from(self.tail & (self.ring_entries - 1));
            let buffer_len = u32::try_from(buffer.len())
                .expect("bounded mapped probe buffer length must fit u32");
            // SAFETY: `base` owns `ring_entries` initialized, writable entries.
            // `index` is masked into that allocation, and `buffer` outlives the
            // temporary io_uring registration. The release store publishes the
            // fully initialized entry to the kernel before advancing its tail.
            unsafe {
                let entry = &mut *self.base.as_ptr().add(index);
                entry.set_addr(
                    u64::try_from(buffer.as_mut_ptr().addr())
                        .expect("buffer address must fit the io_uring u64 ABI"),
                );
                entry.set_len(buffer_len);
                entry.set_bid(buffer_id);
                let tail = types::BufRingEntry::tail(self.base.as_ptr()).cast_mut();
                AtomicU16::from_ptr(tail).store(self.tail.wrapping_add(1), Ordering::Release);
            }
            self.tail = self.tail.wrapping_add(1);
        }
    }

    impl Drop for MappedProbeBufRing {
        fn drop(&mut self) {
            // SAFETY: `base` and `allocation_len` are the exact still-live
            // mapping returned by mmap in `new`; this owner unmaps it once.
            let _ = unsafe {
                libc::munmap(
                    self.base.as_ptr().cast::<libc::c_void>(),
                    self.allocation_len,
                )
            };
        }
    }

    fn submit_probe_entry(
        ring: &mut IoUring,
        entry: &squeue::Entry,
        expected_user_data: u64,
        expected_len: i32,
    ) -> Result<u32, IoUringProbeOutcome> {
        push_probe_entry(ring, entry)?;
        let (user_data, result, flags) = wait_probe_completion(ring)?;
        let outcome =
            classify_probe_completion(user_data, result, expected_user_data, expected_len);
        if matches!(outcome, IoUringProbeOutcome::Supported) {
            Ok(flags)
        } else {
            Err(outcome)
        }
    }

    fn probe_fixed_buffer_operation() -> IoUringProbeOutcome {
        const PROBE_BYTES: usize = size_of::<u64>();
        const PROBE_BYTES_U32: u32 = 8;
        const PROBE_BYTES_I32: i32 = 8;
        const WRITE_USER_DATA: u64 = 1;
        const READ_USER_DATA: u64 = 2;

        // The fixture and backing are declared before the temporary ring so
        // the ring is always dropped first, including submission and
        // unregister errors.
        let mut backing = [0_u8; PROBE_BYTES];
        let (read_stream, write_stream) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => return classify_probe_error(&error),
        };
        if let Err(error) = read_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        if let Err(error) = write_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }

        let mut ring = match IoUring::new(2) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };

        let mut opcode_probe = Probe::new();
        if let Err(error) = ring.submitter().register_probe(&mut opcode_probe) {
            return classify_probe_error(&error);
        }
        if !opcode_probe.is_supported(opcode::ReadFixed::CODE)
            || !opcode_probe.is_supported(opcode::WriteFixed::CODE)
        {
            return IoUringProbeOutcome::Unsupported;
        }

        let io_vec = libc::iovec {
            iov_base: backing.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: backing.len(),
        };
        // SAFETY: `io_vec` points at `backing`, which remains live until after
        // the temporary ring is unregistered or dropped on every return path.
        if let Err(error) = unsafe { ring.submitter().register_buffers(&[io_vec]) } {
            return classify_probe_error(&error);
        }

        backing.copy_from_slice(&1_u64.to_ne_bytes());
        let write_entry = opcode::WriteFixed::new(
            types::Fd(write_stream.as_raw_fd()),
            backing.as_ptr(),
            PROBE_BYTES_U32,
            0,
        )
        .offset(u64::MAX)
        .build()
        .user_data(WRITE_USER_DATA);
        let operation_result =
            submit_probe_entry(&mut ring, &write_entry, WRITE_USER_DATA, PROBE_BYTES_I32)
                .and_then(|_| {
                    backing.fill(0);
                    let read_entry = opcode::ReadFixed::new(
                        types::Fd(read_stream.as_raw_fd()),
                        backing.as_mut_ptr(),
                        PROBE_BYTES_U32,
                        0,
                    )
                    .offset(u64::MAX)
                    .build()
                    .user_data(READ_USER_DATA);
                    submit_probe_entry(&mut ring, &read_entry, READ_USER_DATA, PROBE_BYTES_I32)
                })
                .and_then(|_| {
                    if backing == 1_u64.to_ne_bytes() {
                        Ok(())
                    } else {
                        Err(IoUringProbeOutcome::Error)
                    }
                });
        let unregister_result = ring.submitter().unregister_buffers();

        match (operation_result, unregister_result) {
            (Ok(()), Ok(())) => IoUringProbeOutcome::Supported,
            (Err(outcome), _) => outcome,
            (Ok(()), Err(error)) => classify_probe_error(&error),
        }
    }

    fn probe_provided_buffer_group_operation() -> IoUringProbeOutcome {
        const PROBE_BYTES: usize = size_of::<u64>();
        const PROBE_BYTES_I32: i32 = 8;
        const PROBE_BYTES_U32: u32 = 8;
        const GROUP_ID: u16 = 1;
        const BUFFER_ID: u16 = 7;
        const PROVIDE_USER_DATA: u64 = 3;
        const RECV_USER_DATA: u64 = 4;
        const REPROVIDE_USER_DATA: u64 = 5;
        const REMOVE_USER_DATA: u64 = 6;

        // Backing and descriptors precede the temporary ring so the ring is
        // always dropped before resources that an uncertain submission could
        // still reference.
        let mut backing = [0_u8; PROBE_BYTES];
        let (read_stream, mut write_stream) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => return classify_probe_error(&error),
        };
        if let Err(error) = read_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        if let Err(error) = write_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }

        let mut ring = match IoUring::new(4) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        let mut opcode_probe = Probe::new();
        if let Err(error) = ring.submitter().register_probe(&mut opcode_probe) {
            return classify_probe_error(&error);
        }
        if !opcode_probe.is_supported(opcode::ProvideBuffers::CODE)
            || !opcode_probe.is_supported(opcode::RemoveBuffers::CODE)
            || !opcode_probe.is_supported(opcode::Recv::CODE)
        {
            return IoUringProbeOutcome::Unsupported;
        }

        let provide_entry = opcode::ProvideBuffers::new(
            backing.as_mut_ptr(),
            PROBE_BYTES_I32,
            1,
            GROUP_ID,
            BUFFER_ID,
        )
        .build()
        .user_data(PROVIDE_USER_DATA);
        if let Err(outcome) = submit_probe_entry(&mut ring, &provide_entry, PROVIDE_USER_DATA, 0) {
            return outcome;
        }

        let payload = 2_u64.to_ne_bytes();
        let send_result = write_stream
            .write_all(&payload)
            .map_err(|error| classify_probe_error(&error));
        let recv_result = send_result.and_then(|()| {
            let recv_entry = opcode::Recv::new(
                types::Fd(read_stream.as_raw_fd()),
                std::ptr::null_mut(),
                PROBE_BYTES_U32,
            )
            .buf_group(GROUP_ID)
            .build()
            .flags(squeue::Flags::BUFFER_SELECT)
            .user_data(RECV_USER_DATA);
            submit_probe_entry(&mut ring, &recv_entry, RECV_USER_DATA, PROBE_BYTES_I32)
        });
        let buffer_was_selected = recv_result.is_ok();
        let operation_result = recv_result.and_then(|flags| {
            if cqueue::buffer_select(flags) == Some(BUFFER_ID) && backing == payload {
                Ok(())
            } else {
                Err(IoUringProbeOutcome::Error)
            }
        });

        let cleanup_result = if buffer_was_selected {
            let reprovide_entry = opcode::ProvideBuffers::new(
                backing.as_mut_ptr(),
                PROBE_BYTES_I32,
                1,
                GROUP_ID,
                BUFFER_ID,
            )
            .build()
            .user_data(REPROVIDE_USER_DATA);
            submit_probe_entry(&mut ring, &reprovide_entry, REPROVIDE_USER_DATA, 0).map(|_| ())
        } else {
            Ok(())
        }
        .and_then(|()| {
            let remove_entry = opcode::RemoveBuffers::new(1, GROUP_ID)
                .build()
                .user_data(REMOVE_USER_DATA);
            submit_probe_entry(&mut ring, &remove_entry, REMOVE_USER_DATA, 1).map(|_| ())
        });

        match (operation_result, cleanup_result) {
            (Ok(()), Ok(())) => IoUringProbeOutcome::Supported,
            (Err(outcome), _) => outcome,
            (Ok(()), Err(outcome)) => outcome,
        }
    }

    fn probe_mapped_buffer_ring_operation() -> IoUringProbeOutcome {
        const PROBE_BYTES: usize = size_of::<u64>();
        const PROBE_BYTES_I32: i32 = 8;
        const PROBE_BYTES_U32: u32 = 8;
        const GROUP_ID: u16 = 3;
        const BUFFER_ID: u16 = 17;
        const RECV_USER_DATA: u64 = 14;

        // Backing, descriptors and the mapped buffer-ring owner precede the
        // temporary io_uring so the kernel releases every possible reference
        // before any userspace storage is dropped.
        let mut backing = [0_u8; PROBE_BYTES];
        let (read_stream, mut write_stream) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => return classify_probe_error(&error),
        };
        if let Err(error) = read_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        if let Err(error) = write_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        let mut buffer_ring = match MappedProbeBufRing::new(1) {
            Ok(buffer_ring) => buffer_ring,
            Err(outcome) => return outcome,
        };

        let mut ring = match IoUring::new(2) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        let mut opcode_probe = Probe::new();
        if let Err(error) = ring.submitter().register_probe(&mut opcode_probe) {
            return classify_probe_error(&error);
        }
        if !opcode_probe.is_supported(opcode::Recv::CODE) {
            return IoUringProbeOutcome::Unsupported;
        }

        // SAFETY: `buffer_ring` owns a page-aligned mapping containing exactly
        // `ring_entries` writable BufRingEntry values. It was declared before
        // `ring`, so it remains live until unregister succeeds or ring teardown
        // releases the registration on every early-return path.
        if let Err(error) = unsafe {
            ring.submitter().register_buf_ring_with_flags(
                buffer_ring.registration_addr(),
                buffer_ring.ring_entries(),
                GROUP_ID,
                0,
            )
        } {
            return classify_probe_error(&error);
        }
        buffer_ring.return_buffer(&mut backing, BUFFER_ID);

        let payload = 3_u64.to_ne_bytes();
        let recv_result = write_stream
            .write_all(&payload)
            .map_err(|error| classify_probe_error(&error))
            .and_then(|()| {
                let recv_entry = opcode::Recv::new(
                    types::Fd(read_stream.as_raw_fd()),
                    std::ptr::null_mut(),
                    PROBE_BYTES_U32,
                )
                .buf_group(GROUP_ID)
                .build()
                .flags(squeue::Flags::BUFFER_SELECT)
                .user_data(RECV_USER_DATA);
                submit_probe_entry(&mut ring, &recv_entry, RECV_USER_DATA, PROBE_BYTES_I32)
            });
        let selected_buffer = recv_result
            .as_ref()
            .ok()
            .and_then(|flags| cqueue::buffer_select(*flags));
        let operation_result = recv_result.and_then(|_| {
            if selected_buffer == Some(BUFFER_ID) && backing == payload {
                Ok(())
            } else {
                Err(IoUringProbeOutcome::Error)
            }
        });

        if selected_buffer.is_some() {
            buffer_ring.return_buffer(&mut backing, BUFFER_ID);
        }
        let unregister_result = ring.submitter().unregister_buf_ring(GROUP_ID);

        match (operation_result, unregister_result) {
            (Ok(()), Ok(())) => IoUringProbeOutcome::Supported,
            (Err(outcome), _) => outcome,
            (Ok(()), Err(error)) => classify_probe_error(&error),
        }
    }

    fn probe_multishot_accept_operation() -> IoUringProbeOutcome {
        const ACCEPT_USER_DATA: u64 = 12;
        const CANCEL_USER_DATA: u64 = 13;

        // The listener precedes the temporary ring so the ring always drops
        // first if an uncertain multishot request remains in flight.
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(listener) => listener,
            Err(error) => return classify_probe_error(&error),
        };
        if let Err(error) = listener.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        let address = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => return classify_probe_error(&error),
        };

        let mut ring = match IoUring::new(8) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        let mut opcode_probe = Probe::new();
        if let Err(error) = ring.submitter().register_probe(&mut opcode_probe) {
            return classify_probe_error(&error);
        }
        if !opcode_probe.is_supported(opcode::AcceptMulti::CODE)
            || !opcode_probe.is_supported(opcode::AsyncCancel::CODE)
        {
            return IoUringProbeOutcome::Unsupported;
        }

        let accept_entry = opcode::AcceptMulti::new(types::Fd(listener.as_raw_fd()))
            .flags(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
            .build()
            .user_data(ACCEPT_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &accept_entry) {
            return outcome;
        }
        if let Err(error) = ring.submit() {
            return classify_probe_error(&error);
        }

        let mut clients = Vec::with_capacity(2);
        let mut accepted = Vec::with_capacity(2);
        for _ in 0..2 {
            let client = match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
                Ok(client) => client,
                Err(error) => return classify_probe_error(&error),
            };
            clients.push(client);

            let (user_data, result, flags) = match wait_probe_completion(&mut ring) {
                Ok(completion) => completion,
                Err(outcome) => return outcome,
            };
            if user_data != ACCEPT_USER_DATA {
                if result >= 0 {
                    let _unexpected = match own_accepted_fd(result) {
                        Ok(fd) => fd,
                        Err(outcome) => return outcome,
                    };
                }
                return IoUringProbeOutcome::Error;
            }
            let accepted_fd = match own_accepted_fd(result) {
                Ok(fd) => fd,
                Err(outcome) => return outcome,
            };
            if !cqueue::more(flags)
                || accepted
                    .iter()
                    .any(|existing: &OwnedFd| existing.as_raw_fd() == accepted_fd.as_raw_fd())
            {
                return IoUringProbeOutcome::Error;
            }
            accepted.push(accepted_fd);
        }

        let cancel_entry = opcode::AsyncCancel::new(ACCEPT_USER_DATA)
            .build()
            .user_data(CANCEL_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &cancel_entry) {
            return outcome;
        }
        if let Err(error) = ring.submit_and_wait(2) {
            return classify_probe_error(&error);
        }

        let mut cancel_seen = false;
        let mut terminal_seen = false;
        for _ in 0..2 {
            let Some(completion) = ring.completion().next() else {
                return IoUringProbeOutcome::Error;
            };
            if completion.user_data() == ACCEPT_USER_DATA && completion.result() >= 0 {
                let _unexpected = match own_accepted_fd(completion.result()) {
                    Ok(fd) => fd,
                    Err(outcome) => return outcome,
                };
                return IoUringProbeOutcome::Error;
            }
            match completion.user_data() {
                CANCEL_USER_DATA
                    if completion.result() == 0 && !cqueue::more(completion.flags()) =>
                {
                    cancel_seen = true;
                }
                ACCEPT_USER_DATA
                    if completion.result() == -libc::ECANCELED
                        && !cqueue::more(completion.flags()) =>
                {
                    terminal_seen = true;
                }
                _ => return IoUringProbeOutcome::Error,
            }
        }
        if cancel_seen && terminal_seen && accepted.len() == 2 && clients.len() == 2 {
            IoUringProbeOutcome::Supported
        } else {
            IoUringProbeOutcome::Error
        }
    }

    fn probe_multishot_recv_operation() -> IoUringProbeOutcome {
        const PROBE_BYTES: usize = size_of::<u64>();
        const PROBE_BYTES_I32: i32 = 8;
        const PROBE_BYTES_U32: u32 = 8;
        const BUFFER_COUNT: u16 = 3;
        const GROUP_ID: u16 = 2;
        const FIRST_BUFFER_ID: u16 = 11;
        const PROVIDE_USER_DATA: u64 = 7;
        const RECV_USER_DATA: u64 = 8;
        const CANCEL_USER_DATA: u64 = 9;
        const REPROVIDE_USER_DATA: u64 = 10;
        const REMOVE_USER_DATA: u64 = 11;

        // Backing and descriptors precede the temporary ring so ring drop
        // always cancels any uncertain multishot request before their storage
        // can go out of scope.
        let mut backing = [[0_u8; PROBE_BYTES]; BUFFER_COUNT as usize];
        let (read_stream, mut write_stream) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => return classify_probe_error(&error),
        };
        if let Err(error) = read_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }
        if let Err(error) = write_stream.set_nonblocking(true) {
            return classify_probe_error(&error);
        }

        let mut ring = match IoUring::new(8) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        let mut opcode_probe = Probe::new();
        if let Err(error) = ring.submitter().register_probe(&mut opcode_probe) {
            return classify_probe_error(&error);
        }
        if !opcode_probe.is_supported(opcode::ProvideBuffers::CODE)
            || !opcode_probe.is_supported(opcode::RemoveBuffers::CODE)
            || !opcode_probe.is_supported(opcode::RecvMulti::CODE)
            || !opcode_probe.is_supported(opcode::AsyncCancel::CODE)
        {
            return IoUringProbeOutcome::Unsupported;
        }

        let provide_entry = opcode::ProvideBuffers::new(
            backing.as_mut_ptr().cast::<u8>(),
            PROBE_BYTES_I32,
            BUFFER_COUNT,
            GROUP_ID,
            FIRST_BUFFER_ID,
        )
        .build()
        .user_data(PROVIDE_USER_DATA);
        if let Err(outcome) = submit_probe_entry(&mut ring, &provide_entry, PROVIDE_USER_DATA, 0) {
            return outcome;
        }

        let recv_entry = opcode::RecvMulti::new(types::Fd(read_stream.as_raw_fd()), GROUP_ID)
            .len(PROBE_BYTES_U32)
            .build()
            .user_data(RECV_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &recv_entry) {
            return outcome;
        }
        if let Err(error) = ring.submit() {
            return classify_probe_error(&error);
        }

        let payloads = [3_u64.to_ne_bytes(), 4_u64.to_ne_bytes()];
        let mut selected_ids = [None; 2];
        for (index, payload) in payloads.iter().enumerate() {
            if let Err(error) = write_stream.write_all(payload) {
                return classify_probe_error(&error);
            }
            let (user_data, result, flags) = match wait_probe_completion(&mut ring) {
                Ok(completion) => completion,
                Err(outcome) => return outcome,
            };
            let outcome =
                classify_probe_completion(user_data, result, RECV_USER_DATA, PROBE_BYTES_I32);
            if !matches!(outcome, IoUringProbeOutcome::Supported) {
                return outcome;
            }
            if !cqueue::more(flags) {
                return IoUringProbeOutcome::Error;
            }
            let Some(buffer_id) = cqueue::buffer_select(flags) else {
                return IoUringProbeOutcome::Error;
            };
            let Some(buffer_index) = buffer_id
                .checked_sub(FIRST_BUFFER_ID)
                .map(usize::from)
                .filter(|buffer_index| *buffer_index < backing.len())
            else {
                return IoUringProbeOutcome::Error;
            };
            if selected_ids[..index].contains(&Some(buffer_id)) || backing[buffer_index] != *payload
            {
                return IoUringProbeOutcome::Error;
            }
            selected_ids[index] = Some(buffer_id);
        }

        let cancel_entry = opcode::AsyncCancel::new(RECV_USER_DATA)
            .build()
            .user_data(CANCEL_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &cancel_entry) {
            return outcome;
        }
        if let Err(error) = ring.submit_and_wait(2) {
            return classify_probe_error(&error);
        }

        let mut cancel_seen = false;
        let mut terminal_seen = false;
        for _ in 0..2 {
            let Some(completion) = ring.completion().next() else {
                return IoUringProbeOutcome::Error;
            };
            match completion.user_data() {
                CANCEL_USER_DATA
                    if completion.result() == 0 && !cqueue::more(completion.flags()) =>
                {
                    cancel_seen = true;
                }
                RECV_USER_DATA
                    if completion.result() == -libc::ECANCELED
                        && !cqueue::more(completion.flags()) =>
                {
                    terminal_seen = true;
                }
                _ => return IoUringProbeOutcome::Error,
            }
        }
        if !cancel_seen || !terminal_seen {
            return IoUringProbeOutcome::Error;
        }

        for buffer_id in selected_ids.into_iter().flatten() {
            let buffer_index = usize::from(buffer_id - FIRST_BUFFER_ID);
            let reprovide_entry = opcode::ProvideBuffers::new(
                backing[buffer_index].as_mut_ptr(),
                PROBE_BYTES_I32,
                1,
                GROUP_ID,
                buffer_id,
            )
            .build()
            .user_data(REPROVIDE_USER_DATA);
            if let Err(outcome) =
                submit_probe_entry(&mut ring, &reprovide_entry, REPROVIDE_USER_DATA, 0)
            {
                return outcome;
            }
        }

        let remove_entry = opcode::RemoveBuffers::new(BUFFER_COUNT, GROUP_ID)
            .build()
            .user_data(REMOVE_USER_DATA);
        match submit_probe_entry(
            &mut ring,
            &remove_entry,
            REMOVE_USER_DATA,
            i32::from(BUFFER_COUNT),
        ) {
            Ok(_) => IoUringProbeOutcome::Supported,
            Err(outcome) => outcome,
        }
    }

    fn probe_sqpoll_ring_creation() -> IoUringProbeOutcome {
        const PROBE_ENTRIES: u32 = 2;
        const IDLE_MILLIS: u32 = 1;
        const NOP_USER_DATA: u64 = 7;

        let mut builder = IoUring::<squeue::Entry, cqueue::Entry>::builder();
        builder.setup_sqpoll(IDLE_MILLIS);
        let mut ring = match builder.build(PROBE_ENTRIES) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        if !ring.params().is_setup_sqpoll() {
            return IoUringProbeOutcome::Error;
        }

        let nop_entry = opcode::Nop::new().build().user_data(NOP_USER_DATA);
        match submit_probe_entry(&mut ring, &nop_entry, NOP_USER_DATA, 0) {
            Ok(_) => IoUringProbeOutcome::Supported,
            Err(outcome) => outcome,
        }
    }

    /// Validates a file descriptor for safe use in io_uring operations.
    ///
    /// This prevents SQE injection attacks by rejecting file descriptors that
    /// point to dangerous kernel interfaces or privileged resources.
    fn validate_safe_fd(raw_fd: RawFd) -> io::Result<()> {
        // First check if the fd is valid
        if unsafe { libc::fcntl(raw_fd, libc::F_GETFD) } == -1 {
            return Err(io::Error::last_os_error());
        }

        // Get file status to determine fd type
        let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &mut stat_buf) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let file_type = stat_buf.st_mode & libc::S_IFMT;

        // Allow safe fd types
        match file_type {
            libc::S_IFREG => {
                // Regular files: check if it's a dangerous kernel interface
                let mut path_buf = vec![0u8; 256];
                let proc_path = format!("/proc/self/fd/{}", raw_fd);
                let proc_cstring = match std::ffi::CString::new(proc_path) {
                    Ok(s) => s,
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid fd path",
                        ));
                    }
                };

                let link_len = unsafe {
                    libc::readlink(
                        proc_cstring.as_ptr(),
                        path_buf.as_mut_ptr() as *mut libc::c_char,
                        path_buf.len() - 1,
                    )
                };

                if link_len > 0 {
                    path_buf.truncate(link_len as usize);
                    if let Ok(path_str) = std::str::from_utf8(&path_buf) {
                        // Reject dangerous kernel interfaces
                        if path_str.starts_with("/dev/mem")
                            || path_str.starts_with("/dev/kmem")
                            || path_str.starts_with("/proc/kcore")
                            || path_str.starts_with("/proc/vmcore")
                            || path_str.starts_with("/sys/")
                            || path_str.starts_with("/dev/raw/")
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "fd points to dangerous kernel interface",
                            ));
                        }
                    }
                }
                Ok(())
            }
            libc::S_IFSOCK => Ok(()),    // Sockets are generally safe
            libc::S_IFIFO | 0 => Ok(()), // Pipes; anonymous inodes (eventfd, timerfd, epoll)
            libc::S_IFCHR => {
                // Character devices: check for dangerous ones
                let major = libc::major(stat_buf.st_rdev);
                let minor = libc::minor(stat_buf.st_rdev);

                match major {
                    1 => {
                        // /dev/mem (1,1), /dev/kmem (1,2), /dev/null (1,3), etc.
                        match minor {
                            1 | 2 => Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "character device points to kernel memory interface",
                            )),
                            _ => Ok(()), // Allow other character devices like /dev/null
                        }
                    }
                    _ => Ok(()), // Allow other character devices
                }
            }
            libc::S_IFBLK => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "block devices not allowed in io_uring poll operations",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported file descriptor type for polling",
            )),
        }
    }
    const WAKE_USER_DATA: u64 = u64::MAX;
    const REMOVE_USER_DATA: u64 = u64::MAX - 1;

    /// Identity of the file behind a descriptor, captured when the descriptor
    /// enters the reactor (asupersync-ttg5bg).
    ///
    /// A re-arm compares a fresh `fstat` against this snapshot, which detects a
    /// descriptor number that was closed and reused by another file with one
    /// syscall instead of re-running the full SQE-injection validator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FdIdentity {
        dev: libc::dev_t,
        ino: libc::ino_t,
        mode: libc::mode_t,
    }

    impl FdIdentity {
        /// Placeholder for synthetic registrations seeded by test harnesses;
        /// those registrations are never re-armed.
        #[cfg(any(test, feature = "test-internals"))]
        const fn synthetic() -> Self {
            Self {
                dev: 0,
                ino: 0,
                mode: 0,
            }
        }
    }

    fn fd_identity(raw_fd: RawFd) -> io::Result<FdIdentity> {
        // SAFETY: `stat` is plain old data; fstat fills it and reports an
        // invalid descriptor through its return value.
        let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &raw mut stat_buf) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(FdIdentity {
            dev: stat_buf.st_dev,
            ino: stat_buf.st_ino,
            mode: stat_buf.st_mode,
        })
    }

    #[derive(Debug, Clone, Copy)]
    struct RegistrationInfo {
        raw_fd: RawFd,
        interest: Interest,
        active_poll_user_data: Option<u64>,
        fd_identity: FdIdentity,
        /// Why the polling thread could not submit the last poll, for the next `modify`.
        refusal: Option<i32>,
    }

    /// A poll that waits for the thread that runs `Reactor::poll`: see `request_poll`.
    #[derive(Debug, Clone, Copy)]
    struct PollRequest {
        raw_fd: RawFd,
        interest: Interest,
        fd_identity: FdIdentity,
    }

    #[derive(Debug)]
    struct ReactorState {
        registrations: HashMap<Token, RegistrationInfo>,
        poll_ops: HashMap<u64, Token>,
        /// asupersync-ttg5bg: descriptor-number uniqueness in O(1). `register`
        /// used to scan every registration for a matching fd under this lock.
        fds: HashMap<RawFd, Token>,
        next_poll_user_data: u64,
    }

    impl ReactorState {
        fn new() -> Self {
            Self {
                registrations: HashMap::new(),
                poll_ops: HashMap::new(),
                fds: HashMap::new(),
                next_poll_user_data: 1,
            }
        }

        /// Drops a registration's bookkeeping, including its fd-uniqueness
        /// entry when that entry still points at `token` (synthetic test seeds
        /// share the wake fd and never populate the map).
        fn forget_registration(&mut self, token: Token) -> Option<RegistrationInfo> {
            let info = self.registrations.remove(&token)?;
            if self.fds.get(&info.raw_fd) == Some(&token) {
                self.fds.remove(&info.raw_fd);
            }
            Some(info)
        }

        fn allocate_poll_user_data(&mut self) -> io::Result<u64> {
            for _ in 0..u16::MAX {
                let candidate = self.next_poll_user_data;
                self.next_poll_user_data = self.next_poll_user_data.wrapping_add(1);
                if candidate == 0
                    || candidate == WAKE_USER_DATA
                    || candidate == REMOVE_USER_DATA
                    || self.poll_ops.contains_key(&candidate)
                {
                    continue;
                }
                return Ok(candidate);
            }

            Err(io::Error::other(
                "exhausted io_uring poll user_data allocation space",
            ))
        }
    }

    /// Handle to a registered buffer for zero-copy I/O operations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RegisteredBufferId(u16);

    impl RegisteredBufferId {
        /// Gets the raw buffer ID for use in io_uring operations.
        pub fn id(self) -> u16 {
            self.0
        }
    }

    /// Registered buffer pool for zero-copy I/O operations.
    ///
    /// Provides a pool of pre-registered buffers that can be used for
    /// efficient I/O without kernel/userspace copy overhead. Buffers
    /// must be returned after completion to maintain pool integrity.
    #[derive(Debug)]
    pub struct RegisteredBufferPool {
        /// Available buffer IDs that can be allocated
        available: Vec<RegisteredBufferId>,
        /// Total number of buffers registered
        total_count: u16,
        /// Backing storage kept alive for the full registration lifetime.
        buffers: Vec<Vec<u8>>,
    }

    impl RegisteredBufferPool {
        /// Creates a new buffer pool with the specified number of buffers and size.
        ///
        /// # Arguments
        /// * `buffer_count` - Number of buffers to register (max 65535)
        /// * `buffer_size` - Size of each buffer in bytes
        ///
        /// # Errors
        /// Returns error if buffer_count exceeds u16::MAX or is zero.
        pub fn new(buffer_count: u16, buffer_size: usize) -> io::Result<Self> {
            if buffer_count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "buffer count must be greater than zero",
                ));
            }

            let available = (0..buffer_count).map(RegisteredBufferId).collect();
            let buffers = (0..buffer_count).map(|_| vec![0u8; buffer_size]).collect();

            Ok(Self {
                available,
                total_count: buffer_count,
                buffers,
            })
        }

        /// Allocates a buffer from the pool if available.
        ///
        /// # Returns
        /// Returns `Some(RegisteredBufferId)` if a buffer is available,
        /// `None` if the pool is exhausted.
        pub fn allocate(&mut self) -> Option<RegisteredBufferId> {
            self.available.pop()
        }

        /// Returns a buffer to the pool after use.
        ///
        /// # Arguments
        /// * `buffer_id` - The buffer ID to return to the pool
        ///
        /// # Errors
        /// Returns error if the buffer ID is invalid or already returned.
        pub fn return_buffer(&mut self, buffer_id: RegisteredBufferId) -> io::Result<()> {
            // Validate buffer ID is within range
            if buffer_id.0 >= self.total_count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid buffer ID",
                ));
            }

            // Check if already returned
            if self.available.contains(&buffer_id) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "buffer already returned to pool",
                ));
            }

            self.available.push(buffer_id);
            Ok(())
        }

        /// Returns the number of available buffers in the pool.
        pub fn available_count(&self) -> usize {
            self.available.len()
        }

        /// Returns the total number of buffers in the pool.
        pub fn total_count(&self) -> u16 {
            self.total_count
        }
        /// Returns true if the pool is exhausted (no available buffers).
        pub fn is_exhausted(&self) -> bool {
            self.available.is_empty()
        }
    }

    /// io_uring-based reactor.
    pub struct IoUringReactor {
        ring: Mutex<RingState>,
        state: Mutex<ReactorState>,
        /// Polls to submit, by user_data. Taken after `state` or `ring`, and
        /// never held while one of them is acquired.
        poll_requests: Mutex<BTreeMap<u64, PollRequest>>,
        wake_fd: OwnedFd,
        wake_pending: AtomicBool,
        /// Set until the first poll cycle has armed the wake eventfd poll, and
        /// when a `rearm_wake_poll()` failed during a poll cycle that had
        /// already dequeued (and had to deliver) other completions. The wake
        /// eventfd poll is left unarmed in that case; the next poll cycle
        /// retries the rearm so `Reactor::wake()` interruption is restored
        /// without discarding the completions of the failing cycle.
        wake_rearm_needed: AtomicBool,
        #[cfg(test)]
        before_wake_rearm: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        #[cfg(test)]
        fail_wake_rearm: AtomicBool,
        buffer_pool: Mutex<Option<RegisteredBufferPool>>,
        fixed_buffer_probe: OnceLock<IoUringProbeOutcome>,
        provided_group_probe: OnceLock<IoUringProbeOutcome>,
        mapped_buffer_ring_probe: OnceLock<IoUringProbeOutcome>,
        multishot_accept_probe: OnceLock<IoUringProbeOutcome>,
        multishot_recv_probe: OnceLock<IoUringProbeOutcome>,
        sqpoll_probe: OnceLock<IoUringProbeOutcome>,
        /// Multishot-poll probe gating persistent `EDGE_TRIGGERED` interests.
        multishot_poll_probe: OnceLock<IoUringProbeOutcome>,
    }

    impl std::fmt::Debug for IoUringReactor {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("IoUringReactor")
                .field("state", &self.state)
                .field("wake_fd", &self.wake_fd)
                .field("wake_pending", &self.wake_pending.load(Ordering::Relaxed))
                .field(
                    "wake_rearm_needed",
                    &self.wake_rearm_needed.load(Ordering::Relaxed),
                )
                .field("buffer_pool", &self.buffer_pool)
                .field("fixed_buffer_probe", &self.fixed_buffer_probe.get())
                .field("provided_group_probe", &self.provided_group_probe.get())
                .field(
                    "mapped_buffer_ring_probe",
                    &self.mapped_buffer_ring_probe.get(),
                )
                .field("multishot_accept_probe", &self.multishot_accept_probe.get())
                .field("multishot_recv_probe", &self.multishot_recv_probe.get())
                .field("sqpoll_probe", &self.sqpoll_probe.get())
                .field("multishot_poll_probe", &self.multishot_poll_probe.get())
                .finish_non_exhaustive()
        }
    }

    impl IoUringReactor {
        /// Creates a new io_uring reactor with a default queue size.
        pub fn new() -> io::Result<Self> {
            let ring =
                on_passing_thread(|| IoUring::new(DEFAULT_ENTRIES).and_then(require_ext_arg))?;
            let wake_fd = create_eventfd()?;

            Ok(Self {
                ring: Mutex::new(RingState::new(ring)),
                state: Mutex::new(ReactorState::new()),
                poll_requests: Mutex::new(BTreeMap::new()),
                wake_fd,
                wake_pending: AtomicBool::new(false),
                // The first poll() arms the eventfd. Its thread submits every
                // poll, so that this one gets no completion: see `request_poll`.
                wake_rearm_needed: AtomicBool::new(true),
                #[cfg(test)]
                before_wake_rearm: Mutex::new(None),
                #[cfg(test)]
                fail_wake_rearm: AtomicBool::new(false),
                buffer_pool: Mutex::new(None),
                fixed_buffer_probe: OnceLock::new(),
                provided_group_probe: OnceLock::new(),
                mapped_buffer_ring_probe: OnceLock::new(),
                multishot_accept_probe: OnceLock::new(),
                multishot_recv_probe: OnceLock::new(),
                sqpoll_probe: OnceLock::new(),
                multishot_poll_probe: OnceLock::new(),
            })
        }

        fn fixed_buffer_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .fixed_buffer_probe
                .get_or_init(|| on_passing_thread(probe_fixed_buffer_operation))
        }

        fn provided_group_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .provided_group_probe
                .get_or_init(|| on_passing_thread(probe_provided_buffer_group_operation))
        }

        fn mapped_buffer_ring_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .mapped_buffer_ring_probe
                .get_or_init(|| on_passing_thread(probe_mapped_buffer_ring_operation))
        }

        fn multishot_recv_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .multishot_recv_probe
                .get_or_init(|| on_passing_thread(probe_multishot_recv_operation))
        }

        fn multishot_accept_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .multishot_accept_probe
                .get_or_init(|| on_passing_thread(probe_multishot_accept_operation))
        }

        fn sqpoll_probe_outcome(&self) -> IoUringProbeOutcome {
            *self
                .sqpoll_probe
                .get_or_init(|| on_passing_thread(probe_sqpoll_ring_creation))
        }

        pub(in crate::runtime::reactor) fn capability_probes(
            &self,
            policy: IoUringCapabilityPolicy,
        ) -> [Option<IoUringProbeOutcome>; 6] {
            let mut probes = [None; 6];
            let capability = IoUringCapability::FixedBuffers;
            if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                probes[capability.index()] = Some(self.fixed_buffer_probe_outcome());
            }
            let capability = IoUringCapability::ProvidedGroups;
            let provided_group_outcome =
                if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                    let outcome = self.provided_group_probe_outcome();
                    probes[capability.index()] = Some(outcome);
                    Some(outcome)
                } else {
                    None
                };
            let capability = IoUringCapability::MultishotRecv;
            if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                probes[capability.index()] = Some(
                    if matches!(provided_group_outcome, Some(IoUringProbeOutcome::Supported)) {
                        self.multishot_recv_probe_outcome()
                    } else {
                        IoUringProbeOutcome::Dependency
                    },
                );
            }
            let capability = IoUringCapability::MappedBufferRing;
            if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                probes[capability.index()] = Some(self.mapped_buffer_ring_probe_outcome());
            }
            let capability = IoUringCapability::MultishotAccept;
            if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                probes[capability.index()] = Some(self.multishot_accept_probe_outcome());
            }
            let capability = IoUringCapability::SqPoll;
            if policy.is_requested(capability) && !policy.is_forced_off(capability) {
                probes[capability.index()] = Some(self.sqpoll_probe_outcome());
            }
            probes
        }

        /// Whether the kernel keeps a poll request armed across completions,
        /// probed on the first persistent `EDGE_TRIGGERED` interest (see
        /// `probe_multishot_poll_operation`). Only a definitive answer is
        /// cached: a transient failure, such as `EMFILE` while the probe opens
        /// its temporary ring, is probed again by the next such interest.
        fn multishot_poll_probe_outcome(&self) -> IoUringProbeOutcome {
            if let Some(&outcome) = self.multishot_poll_probe.get() {
                return outcome;
            }
            let outcome = on_passing_thread(probe_multishot_poll_operation);
            if matches!(
                outcome,
                IoUringProbeOutcome::Supported | IoUringProbeOutcome::Unsupported
            ) {
                let _ = self.multishot_poll_probe.set(outcome);
            }
            outcome
        }

        /// Refuses a persistent `EDGE_TRIGGERED` interest with a typed error
        /// on a kernel without multishot poll (`IORING_POLL_ADD_MULTI`, Linux
        /// 5.13+), instead of quietly serving it one-shot (asupersync-ubwvb0).
        /// Every other interest is accepted unchanged.
        fn ensure_poll_mode_supported(&self, interest: Interest) -> io::Result<()> {
            if !is_multishot(interest) {
                return Ok(());
            }
            match self.multishot_poll_probe_outcome() {
                IoUringProbeOutcome::Supported => Ok(()),
                IoUringProbeOutcome::Unsupported => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "EDGE_TRIGGERED on io_uring needs multishot poll \
                     (IORING_POLL_ADD_MULTI, Linux 5.13+), which this kernel rejects",
                )),
                IoUringProbeOutcome::Permission => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the io_uring multishot poll probe was denied",
                )),
                outcome => Err(io::Error::other(format!(
                    "the io_uring multishot poll probe did not complete: {outcome:?}"
                ))),
            }
        }

        /// Leaves a new poll to the thread that runs `poll`.
        ///
        /// The kernel hands a finished poll to the thread that submitted it and
        /// interrupts the system call in which that thread waits. A thread that
        /// only builds a runtime or opens a socket must not get that: its own
        /// blocking reads would end with `Interrupted` (asupersync-2mc31r).
        /// A thread that runs `poll` itself, such as the caller of `block_on`
        /// on a current-thread runtime, still can.
        fn request_poll(
            &self,
            raw_fd: RawFd,
            interest: Interest,
            user_data: u64,
            fd_identity: FdIdentity,
        ) -> io::Result<()> {
            self.ensure_poll_mode_supported(interest)?;
            self.poll_requests.lock().insert(
                user_data,
                PollRequest {
                    raw_fd,
                    interest,
                    fd_identity,
                },
            );
            // Whoever locks the ring after this takes the request along. A
            // poller that has it already must come back for the request.
            if self.ring.try_lock().is_none()
                && let Err(error) = self.wake()
            {
                let _ = self.submit_poll_remove(user_data, is_multishot(interest));
                return Err(error);
            }
            Ok(())
        }

        /// Cancels a poll by user_data. A multishot poll is cancelled with AsyncCancel:
        /// a PollRemove that races one of its events fails with EALREADY and leaves it
        /// armed, which only a single-shot poll, completing anyway, can afford.
        ///
        /// Unlike a new poll, the calling thread submits this itself: a cancellation
        /// leaves nothing behind that could complete later, and the kernel lets go of
        /// a dropped socket at once.
        fn submit_poll_remove(&self, target_user_data: u64, multishot: bool) -> io::Result<()> {
            if self
                .poll_requests
                .lock()
                .remove(&target_user_data)
                .is_some()
            {
                return Ok(());
            }
            let mut ring = self.lock_ring_for_mutation();
            ring.queue_poll_remove(target_user_data, multishot);
            ring.flush_pending_poll_removes()
        }

        fn drain_wake_fd(&self) {
            let fd = self.wake_fd.as_raw_fd();
            let mut buf = [0u8; 8];
            loop {
                let n =
                    unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
                if n >= 0 {
                    continue;
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    break;
                }
                break;
            }
        }

        /// The caller keeps the ring locked from wake completion consumption
        /// through rearm, so another poll cannot wait with no wake poll armed.
        fn rearm_wake_poll(&self, ring: &mut RingState) -> io::Result<()> {
            #[cfg(test)]
            if self.fail_wake_rearm.load(Ordering::Acquire) {
                return Err(io::Error::other("injected wake poll rearm failure"));
            }
            if let Err(err) = submit_poll_entry(
                ring,
                self.wake_fd.as_raw_fd(),
                Interest::READABLE,
                WAKE_USER_DATA,
            ) {
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                ring.submit()?;
                submit_poll_entry(
                    ring,
                    self.wake_fd.as_raw_fd(),
                    Interest::READABLE,
                    WAKE_USER_DATA,
                )?;
            }
            // A queued wake poll already has an owner: wake_fd lives as long
            // as the ring. A failed submit must not make the next cycle push
            // a second poll with the same WAKE_USER_DATA. Every wait submits
            // queued entries before blocking, so it can finish this one.
            let _ = ring.submit();
            Ok(())
        }

        /// Registers a buffer pool for zero-copy I/O operations.
        ///
        /// This method registers a pool of buffers with the kernel for
        /// efficient I/O operations. Requires kernel version 5.7 or later.
        ///
        /// # Arguments
        /// * `buffer_count` - Number of buffers to register (max 65535)
        /// * `buffer_size` - Size of each buffer in bytes
        ///
        /// # Errors
        /// Returns error if:
        /// - Buffer pool is already registered
        /// - Kernel version is insufficient
        /// - Buffer registration fails
        /// - Invalid parameters
        pub fn register_buffer_pool(
            &self,
            buffer_count: u16,
            buffer_size: usize,
        ) -> io::Result<()> {
            if !self.is_buffer_registration_supported()? {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "registered buffers require kernel 5.7+",
                ));
            }

            let mut pool_guard = self.buffer_pool.lock();
            if pool_guard.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "buffer pool already registered",
                ));
            }

            let mut pool = RegisteredBufferPool::new(buffer_count, buffer_size)?;
            let io_vecs: Vec<libc::iovec> = pool
                .buffers
                .iter_mut()
                .map(|buf| libc::iovec {
                    iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                    iov_len: buf.len(),
                })
                .collect();

            let ring = self.lock_ring_for_mutation();
            // SAFETY: `io_vecs` points at the owned `buffers` backing storage for
            // the full registration lifetime because `pool` stores each buffer.
            match unsafe { ring.submitter().register_buffers(&io_vecs) } {
                Ok(()) => {
                    *pool_guard = Some(pool);
                    Ok(())
                }
                Err(err) => Err(io::Error::other(format!(
                    "failed to register buffers: {err}"
                ))),
            }
        }

        /// Unregisters the buffer pool.
        ///
        /// # Errors
        /// Returns error if no buffer pool is registered or unregistration fails.
        pub fn unregister_buffer_pool(&self) -> io::Result<()> {
            let mut pool_guard = self.buffer_pool.lock();
            if pool_guard.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no buffer pool registered",
                ));
            }

            let ring = self.lock_ring_for_mutation();
            match ring.submitter().unregister_buffers() {
                Ok(()) => {
                    *pool_guard = None;
                    Ok(())
                }
                Err(err) => Err(io::Error::other(format!(
                    "failed to unregister buffers: {err}"
                ))),
            }
        }

        /// Allocates a buffer from the registered pool.
        ///
        /// # Returns
        /// Returns `Some(RegisteredBufferId)` if a buffer is available,
        /// `None` if the pool is exhausted or not registered.
        pub fn allocate_buffer(&self) -> Option<RegisteredBufferId> {
            self.buffer_pool.lock().as_mut()?.allocate()
        }

        /// Returns a buffer to the pool after use.
        ///
        /// # Arguments
        /// * `buffer_id` - The buffer ID to return to the pool
        ///
        /// # Errors
        /// Returns error if no pool is registered or buffer ID is invalid.
        pub fn return_buffer(&self, buffer_id: RegisteredBufferId) -> io::Result<()> {
            let mut pool_guard = self.buffer_pool.lock();
            let pool = pool_guard.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no buffer pool registered")
            })?;
            pool.return_buffer(buffer_id)
        }

        /// Returns the number of available buffers in the pool.
        ///
        /// Returns 0 if no pool is registered.
        pub fn available_buffer_count(&self) -> usize {
            self.buffer_pool
                .lock()
                .as_ref()
                .map_or(0, |pool| pool.available_count())
        }

        /// Returns the total number of buffers in the pool.
        ///
        /// Returns 0 if no pool is registered.
        pub fn total_buffer_count(&self) -> u16 {
            self.buffer_pool
                .lock()
                .as_ref()
                .map_or(0, |pool| pool.total_count())
        }

        /// Returns true if the buffer pool is exhausted.
        ///
        /// Returns false if no pool is registered.
        pub fn is_buffer_pool_exhausted(&self) -> bool {
            self.buffer_pool
                .lock()
                .as_ref()
                .is_some_and(RegisteredBufferPool::is_exhausted)
        }

        /// Checks whether the kernel accepts fixed-buffer registration.
        ///
        /// # Errors
        /// Returns a classified error if the bounded registration probe could
        /// not establish either support or an authoritative unsupported result.
        pub fn is_buffer_registration_supported(&self) -> io::Result<bool> {
            match self.fixed_buffer_probe_outcome() {
                IoUringProbeOutcome::Supported => Ok(true),
                IoUringProbeOutcome::Unsupported => Ok(false),
                IoUringProbeOutcome::Permission => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fixed-buffer registration probe was denied",
                )),
                IoUringProbeOutcome::Resource => Err(io::Error::other(
                    "fixed-buffer registration probe exhausted a bounded resource",
                )),
                IoUringProbeOutcome::Dependency => Err(io::Error::other(
                    "fixed-buffer registration probe dependency was inactive",
                )),
                IoUringProbeOutcome::Error => Err(io::Error::other(
                    "fixed-buffer registration probe failed without a supported classification",
                )),
            }
        }
    }

    impl Reactor for IoUringReactor {
        fn register(
            &self,
            source: &dyn Source,
            token: Token,
            interest: Interest,
        ) -> io::Result<()> {
            let raw_fd = source.as_raw_fd();
            let mut state = self.state.lock();
            if state.registrations.contains_key(&token) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "token already registered",
                ));
            }
            if state.fds.contains_key(&raw_fd) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "fd already registered",
                ));
            }
            // asupersync-ttg5bg: the SQE-injection guard runs once, when the
            // descriptor enters the reactor; re-arms compare the identity
            // snapshot taken here instead of re-validating on every PollAdd.
            validate_safe_fd(raw_fd)?;
            let fd_identity = fd_identity(raw_fd)?;
            let poll_user_data = state.allocate_poll_user_data()?;
            self.request_poll(raw_fd, interest, poll_user_data, fd_identity)?;
            state.poll_ops.insert(poll_user_data, token);
            state.fds.insert(raw_fd, token);
            state.registrations.insert(
                token,
                RegistrationInfo {
                    raw_fd,
                    interest,
                    active_poll_user_data: Some(poll_user_data),
                    fd_identity,
                    refusal: None,
                },
            );
            Ok(())
        }

        fn modify(&self, token: Token, interest: Interest) -> io::Result<()> {
            let mut state = self.state.lock();
            let info =
                state.registrations.get(&token).copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "token not registered")
                })?;
            // One fstat per re-arm: a closed descriptor reports EBADF, and a
            // descriptor number reused by another file no longer matches the
            // identity captured at registration (asupersync-ttg5bg). Either way
            // the registration is stale and is pruned so the number can be
            // registered afresh.
            let stale = match fd_identity(info.raw_fd) {
                Err(err) => Some(err),
                Ok(identity) if identity != info.fd_identity => {
                    Some(io::Error::from_raw_os_error(libc::EBADF))
                }
                Ok(_) => None,
            };
            if let Some(err) = stale {
                let stale_user_data = remove_registration_poll_ops(&mut state, token);
                state.forget_registration(token);
                for poll_user_data in stale_user_data {
                    let _ = self.submit_poll_remove(poll_user_data, is_multishot(info.interest));
                }
                return Err(err);
            }

            // The task that armed the refused poll got only an ERROR event. This
            // call is its retry, and the place where it can learn the reason.
            if let Some(errno) = info.refusal {
                if let Some(info) = state.registrations.get_mut(&token) {
                    info.refusal = None;
                }
                return Err(io::Error::from_raw_os_error(errno));
            }

            if modify_keeps_armed_poll(&info, interest) {
                return Ok(());
            }

            let new_poll_user_data = state.allocate_poll_user_data()?;
            self.request_poll(info.raw_fd, interest, new_poll_user_data, info.fd_identity)?;
            if let Some(old_poll_user_data) = info.active_poll_user_data {
                let _ = self.submit_poll_remove(old_poll_user_data, is_multishot(info.interest));
            }
            state.poll_ops.insert(new_poll_user_data, token);
            let info = state
                .registrations
                .get_mut(&token)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token not registered"))?;
            info.interest = interest;
            info.active_poll_user_data = Some(new_poll_user_data);
            Ok(())
        }

        fn deregister(&self, token: Token) -> io::Result<()> {
            let mut state = self.state.lock();
            let info = state
                .forget_registration(token)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token not registered"))?;
            let stale_user_data = remove_registration_poll_ops(&mut state, token);
            for poll_user_data in stale_user_data {
                let _ = self.submit_poll_remove(poll_user_data, is_multishot(info.interest));
            }
            Ok(())
        }

        fn poll(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<usize> {
            events.clear();

            let mut ring = self.ring.lock();
            // Removal failures cannot be forgotten after deregister drops
            // the token, nor may a failed add become an untracked kernel poll.
            // Queue retained cancellations before entering any wait.
            ring.flush_pending_poll_removes()?;
            // A prior cycle may have deferred a failed wake-poll rearm so that
            // it could still deliver the completions it had already dequeued.
            // Retry under the same ring lock before entering any wait. A
            // failure cannot be ignored: waiting without an armed wake poll
            // could block the next rearm or driver mutation indefinitely.
            if self.wake_rearm_needed.load(Ordering::Acquire) {
                self.rearm_wake_poll(&mut ring)?;
                self.wake_rearm_needed.store(false, Ordering::Release);
            }

            // A wake-poll rearm failure must NOT short-circuit this batch: the
            // completions already dequeued from the kernel CQ (below) would be
            // lost forever — their poll_ops entries would leak, their
            // active_poll_user_data would stay Some, and no Event would be
            // emitted, permanently hanging the waiting tasks. Capture any rearm
            // error and defer it until after the whole batch is processed and
            // its events are emitted (see the wake_rearm_result handling below).
            let mut wake_rearm_result: io::Result<()> = Ok(());
            let mut refused = SmallVec::<[(u64, i32); 4]>::new();
            let mut poll_completions = SmallVec::<[(u64, i32, u32); 64]>::new();
            let mut timeout = timeout;
            let mut looked_again = false;
            let mut dropped = false;
            loop {
                refused.extend(self.submit_requested_polls(&mut ring));
                // Refused polls have to be reported now, so there is no wait then,
                // and a failure of the same system call must not hide them.
                if !refused.is_empty() {
                    timeout = Some(Duration::ZERO);
                }
                if let Err(error) = ring.wait(timeout)
                    && refused.is_empty()
                    && poll_completions.is_empty()
                    && !dropped
                {
                    self.wake_rearm_needed
                        .store(wake_rearm_result.is_err(), Ordering::Release);
                    return Err(error);
                }

                let (completions, lost) = ring.take_completions();
                dropped |= lost;

                let mut woken = false;
                for (user_data, res, flags) in completions {
                    if user_data == WAKE_USER_DATA {
                        woken = true;
                        // Clear the coalescing flag before draining so concurrent
                        // wake() calls during this drain window enqueue a fresh
                        // wakeup instead of being suppressed forever.
                        self.wake_pending.store(false, Ordering::Release);
                        self.drain_wake_fd();
                        #[cfg(test)]
                        {
                            let observe = self.before_wake_rearm.lock().take();
                            if let Some(observe) = observe {
                                observe();
                            }
                        }
                        if let Err(err) = self.rearm_wake_poll(&mut ring) {
                            wake_rearm_result = Err(err);
                        }
                        // br-asupersync-zft20e: a concurrent wake() between
                        // store(false) and drain_wake_fd() succeeded (set
                        // wake_pending=true and wrote to eventfd), but its write
                        // was absorbed by drain. The newly-armed wake poll would
                        // then never fire (eventfd=0) and future wake() calls
                        // would early-return on the now-true wake_pending. If
                        // wake_pending is observed true after rearm, re-publish
                        // the missed write so the new poll fires.
                        if self.wake_pending.load(Ordering::Acquire) {
                            let value: u64 = 1;
                            let bytes = value.to_ne_bytes();
                            // SAFETY: wake_fd is owned for the reactor lifetime
                            // and EFD_NONBLOCK; a buffer-overflow EAGAIN means
                            // the eventfd already has the maximum counter, so
                            // the next poll cycle will fire.
                            let _ = unsafe {
                                libc::write(
                                    self.wake_fd.as_raw_fd(),
                                    bytes.as_ptr().cast::<libc::c_void>(),
                                    bytes.len(),
                                )
                            };
                        }
                        continue;
                    }
                    poll_completions.push((user_data, res, flags));
                }
                // The lost completion can be that of the wake poll itself.
                if lost && !woken {
                    wake_rearm_result = self.rearm_wake_poll(&mut ring);
                }

                // The wait may have ended for a poll that another thread requested
                // meanwhile. Submit it and look once more without waiting: a source
                // that is ready already is then reported by this call, as epoll
                // does. Only once, so that a stream of requests cannot hold the
                // events back.
                if looked_again || !woken || self.poll_requests.lock().is_empty() {
                    break;
                }
                looked_again = true;
                timeout = Some(Duration::ZERO);
            }

            // Publish a failed rearm before releasing the ring. A competing
            // poller must repair it (or return its error) before it can wait.
            self.wake_rearm_needed
                .store(wake_rearm_result.is_err(), Ordering::Release);
            drop(ring);

            let mut emitted_events = SmallVec::<[Event; 64]>::new();
            let mut deferred_poll_removes = SmallVec::<[u64; 16]>::new();
            if dropped || !refused.is_empty() || !poll_completions.is_empty() {
                let mut state = self.state.lock();
                state.note_refused_polls(&refused);
                let refused = refused
                    .into_iter()
                    .map(|(user_data, errno)| (user_data, -errno, 0));
                self.complete_poll_batch_locked(
                    &mut state,
                    refused.chain(poll_completions),
                    &mut emitted_events,
                    &mut deferred_poll_removes,
                );
                if dropped {
                    self.replace_armed_polls_locked(&mut state, &mut emitted_events);
                }
            }
            // Deferred removes name ended polls, or replaced ones already cancelled.
            for poll_user_data in deferred_poll_removes {
                let _ = self.submit_poll_remove(poll_user_data, false);
            }
            for event in emitted_events {
                events.push(event);
            }

            match wake_rearm_result {
                Ok(()) => Ok(events.len()),
                Err(err) => {
                    // The failed rearm was recorded while holding the ring. Another
                    // poll may have repaired it since: leave that state alone.
                    if events.is_empty() {
                        // Nothing to deliver, so the error loses no completion.
                        Err(err)
                    } else {
                        // The kernel will not repeat the completions behind these
                        // events. Err would make the io_driver skip their wakers
                        // and strand the tasks; the next cycle retries the rearm.
                        Ok(events.len())
                    }
                }
            }
        }

        fn wake(&self) -> io::Result<()> {
            if self.wake_pending.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            let value: u64 = 1;
            let fd = self.wake_fd.as_raw_fd();
            let bytes = value.to_ne_bytes();
            let written =
                unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
            if written >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            self.wake_pending.store(false, Ordering::Release);
            Err(err)
        }

        fn registration_count(&self) -> usize {
            self.state.lock().registrations.len()
        }
    }

    #[inline]
    fn completion_errno(res: i32) -> Option<i32> {
        (res < 0).then_some(-res)
    }

    #[inline]
    fn is_poll_cancellation_errno(errno: i32) -> bool {
        matches!(errno, libc::ECANCELED | libc::ENOENT)
    }

    #[inline]
    fn is_terminal_fd_errno(errno: i32) -> bool {
        matches!(errno, libc::EBADF | libc::ENODEV)
    }

    fn submit_poll_entry(
        ring: &mut IoUring,
        raw_fd: RawFd,
        interest: Interest,
        user_data: u64,
    ) -> io::Result<()> {
        let mask = interest_to_poll_mask(interest);
        let entry = opcode::PollAdd::new(types::Fd(raw_fd), mask)
            .multi(is_multishot(interest))
            .build()
            .user_data(user_data);

        // SAFETY: PollAdd, single-shot or multishot, only uses the fd and interest
        // mask. User polls name a private duplicate kept until SQ consumption,
        // when the kernel owns the file reference; wake_fd lives with the ring.
        // Descriptors arrive only through `register`, which runs the SQE-injection
        // validator once, through `modify` or an automatic re-arm, which re-check
        // the registered identity, or as the wake eventfd (asupersync-ttg5bg).
        unsafe {
            ring.submission().push(&entry).map_err(push_error_to_io)?;
        }
        Ok(())
    }

    fn interest_to_poll_mask(interest: Interest) -> u32 {
        let mut mask = 0u32;
        if interest.is_readable() {
            mask |= libc::POLLIN as u32;
            mask |= libc::POLLRDHUP as u32;
        }
        if interest.is_writable() {
            mask |= libc::POLLOUT as u32;
        }
        if interest.is_priority() {
            mask |= libc::POLLPRI as u32;
        }
        if interest.is_error() {
            mask |= libc::POLLERR as u32;
        }
        if interest.is_hup() {
            mask |= libc::POLLHUP as u32;
            mask |= libc::POLLRDHUP as u32;
        }
        if interest.is_edge_triggered() {
            mask |= libc::EPOLLET as u32;
        }
        mask
    }

    fn poll_mask_to_interest(mask: u32) -> Interest {
        let mut interest = Interest::NONE;
        if (mask & libc::POLLIN as u32) != 0 {
            interest = interest.add(Interest::READABLE);
        }
        if (mask & libc::POLLOUT as u32) != 0 {
            interest = interest.add(Interest::WRITABLE);
        }
        if (mask & libc::POLLPRI as u32) != 0 {
            interest = interest.add(Interest::PRIORITY);
        }
        if (mask & libc::POLLERR as u32) != 0 {
            interest = interest.add(Interest::ERROR);
        }
        if (mask & (libc::POLLHUP | libc::POLLRDHUP) as u32) != 0 {
            interest = interest.add(Interest::HUP);
        }
        interest
    }

    fn push_poll_remove_entry(ring: &mut IoUring, target: u64, multishot: bool) -> io::Result<()> {
        // A poll remove racing an event fails with EALREADY: see `submit_poll_remove`.
        let entry = if multishot {
            opcode::AsyncCancel::new(target).build()
        } else {
            opcode::PollRemove::new(target).build()
        }
        .user_data(REMOVE_USER_DATA);
        // SAFETY: PollRemove and AsyncCancel name their target by user_data only.
        unsafe {
            ring.submission().push(&entry).map_err(push_error_to_io)?;
        }
        Ok(())
    }

    /// Applies poll completions `(user_data, result, CQE flags)` to the
    /// registration table. A completion with `IORING_CQE_F_MORE` comes from a
    /// multishot poll that stays armed, and so does its registration; any other
    /// completion disarms it until `modify`, except that a persistent edge
    /// registration ended with readiness, or any active registration cancelled
    /// externally, is pushed onto `polls_to_rearm` (asupersync-46kfli).
    fn process_completion_batch_locked(
        state: &mut ReactorState,
        completions: impl IntoIterator<Item = (u64, i32, u32)>,
        emitted_events: &mut SmallVec<[Event; 64]>,
        deferred_poll_removes: &mut SmallVec<[u64; 16]>,
        polls_to_rearm: &mut SmallVec<[Token; 4]>,
    ) {
        for (user_data, res, flags) in completions {
            let more = cqueue::more(flags);
            let Some(token) = state.poll_op_token(user_data, more) else {
                continue;
            };
            let Some(info) = state.registrations.get(&token).copied() else {
                continue;
            };
            // Poll completions can arrive after cancellation, deregistration,
            // or rearm. Only the currently active user_data is allowed to
            // mutate the registration; older CQEs are stale kernel echoes.
            if info.active_poll_user_data != Some(user_data) {
                continue;
            }
            if !more && let Some(info) = state.registrations.get_mut(&token) {
                info.active_poll_user_data = None;
            }
            let multishot = is_multishot(info.interest);
            match completion_errno(res) {
                None => {
                    let interest = poll_mask_to_interest(res as u32);
                    if !interest.is_empty() {
                        emitted_events.push(Event::new(token, interest));
                    }
                    if multishot && !more {
                        polls_to_rearm.push(token);
                    }
                }
                // Reactor-initiated cancellations have already replaced or removed
                // their registration. A final cancellation of any active poll
                // is external (for example, its submitting thread exited).
                Some(errno) if is_poll_cancellation_errno(errno) && !more => {
                    polls_to_rearm.push(token);
                }
                Some(errno) if is_poll_cancellation_errno(errno) && !multishot => {}
                Some(errno) if is_terminal_fd_errno(errno) => {
                    // The fd was closed out from under an in-flight poll
                    // (EBADF/ENODEV). Surface it as an error readiness event so
                    // the waiting task wakes and observes the failure instead of
                    // hanging forever on a registration that is silently gone.
                    emitted_events.push(Event::errored(token));
                    deferred_poll_removes.extend(remove_registration_poll_ops(state, token));
                    state.forget_registration(token);
                }
                Some(_) => emitted_events.push(Event::errored(token)),
            }
        }
    }

    fn create_eventfd() -> io::Result<OwnedFd> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is newly created and owned by this function.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(owned)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::net::UnixStream;
        use std::os::{fd::RawFd, unix::io::AsRawFd};

        #[derive(Debug)]
        struct RawFdSource(RawFd);

        impl AsRawFd for RawFdSource {
            fn as_raw_fd(&self) -> RawFd {
                self.0
            }
        }

        pub(super) fn new_or_skip() -> Option<IoUringReactor> {
            match IoUringReactor::new() {
                Ok(reactor) => Some(reactor),
                Err(err) => {
                    assert!(
                        matches!(
                            err.kind(),
                            io::ErrorKind::Unsupported
                                | io::ErrorKind::PermissionDenied
                                | io::ErrorKind::Other
                                | io::ErrorKind::InvalidInput
                        ),
                        "unexpected io_uring error kind: {err:?}"
                    );
                    // A skipped test is indistinguishable from a passing one in
                    // the summary line; `skip` says so on stderr (visible under
                    // --nocapture) so a "2 passed in 0.00s" lane on a host
                    // without io_uring is not mistaken for proof
                    // (asupersync-ttg5bg).
                    skip(format_args!("reactor construction failed: {err}"));
                    None
                }
            }
        }

        #[test]
        fn fixed_buffer_capability_probe_executes_is_classified_gated_and_cached() {
            assert_eq!(
                classify_probe_error(&io::Error::from_raw_os_error(libc::EINVAL)),
                IoUringProbeOutcome::Unsupported
            );
            assert_eq!(
                classify_probe_error(&io::Error::from_raw_os_error(libc::EPERM)),
                IoUringProbeOutcome::Permission
            );
            assert_eq!(
                classify_probe_error(&io::Error::from_raw_os_error(libc::ENOMEM)),
                IoUringProbeOutcome::Resource
            );
            assert_eq!(
                classify_probe_error(&io::Error::from_raw_os_error(libc::EIO)),
                IoUringProbeOutcome::Error
            );
            assert_eq!(
                classify_probe_completion(11, 8, 11, 8),
                IoUringProbeOutcome::Supported
            );
            assert_eq!(
                classify_probe_completion(12, 8, 11, 8),
                IoUringProbeOutcome::Error
            );
            assert_eq!(
                classify_probe_completion(11, 7, 11, 8),
                IoUringProbeOutcome::Error
            );
            assert_eq!(
                classify_probe_completion(11, -libc::EPERM, 11, 8),
                IoUringProbeOutcome::Permission
            );
            assert_eq!(
                classify_probe_completion(11, i32::MIN, 11, 8),
                IoUringProbeOutcome::Error
            );

            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::FixedBuffers;
            let forced = IoUringCapabilityPolicy::new()
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            assert!(
                reactor.capability_probes(forced)[capability.index()].is_none(),
                "forced-off capability should not be probed"
            );
            assert!(
                reactor.fixed_buffer_probe.get().is_none(),
                "force-off must precede kernel work"
            );

            let requested = IoUringCapabilityPolicy::new().with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested fixed buffers should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached fixed-buffer outcome should remain observable");
            assert_eq!(first, second);
            assert_eq!(reactor.fixed_buffer_probe.get().copied(), Some(first));
        }

        #[test]
        fn provided_group_capability_probe_is_gated_and_cached() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::ProvidedGroups;
            let forced = IoUringCapabilityPolicy::new()
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            assert!(
                reactor.capability_probes(forced)[capability.index()].is_none(),
                "forced-off capability should not be probed"
            );
            assert!(
                reactor.provided_group_probe.get().is_none(),
                "force-off must precede kernel work"
            );

            let requested = IoUringCapabilityPolicy::new().with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested provided groups should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached provided-group outcome should remain observable");
            assert_eq!(first, second);
            assert_eq!(reactor.provided_group_probe.get().copied(), Some(first));
        }

        #[test]
        fn mapped_buffer_ring_capability_probe_is_gated_and_cached() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::MappedBufferRing;
            let forced = IoUringCapabilityPolicy::new()
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            assert!(reactor.capability_probes(forced)[capability.index()].is_none());
            assert!(reactor.mapped_buffer_ring_probe.get().is_none());

            let requested = IoUringCapabilityPolicy::new().with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested mapped buffer ring should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached mapped buffer-ring outcome should remain observable");
            assert_eq!(first, second);
            assert_eq!(reactor.mapped_buffer_ring_probe.get().copied(), Some(first));
        }

        #[test]
        fn multishot_recv_capability_probe_requires_dependency_and_is_cached() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::MultishotRecv;
            let without_dependency =
                IoUringCapabilityPolicy::new().with_requested(capability, true);
            assert_eq!(
                reactor.capability_probes(without_dependency)[capability.index()],
                Some(IoUringProbeOutcome::Dependency)
            );
            assert!(reactor.provided_group_probe.get().is_none());
            assert!(reactor.multishot_recv_probe.get().is_none());

            let forced = IoUringCapabilityPolicy::new()
                .with_requested(IoUringCapability::ProvidedGroups, true)
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            let forced_probes = reactor.capability_probes(forced);
            assert!(forced_probes[capability.index()].is_none());
            assert!(reactor.multishot_recv_probe.get().is_none());

            let requested = IoUringCapabilityPolicy::new()
                .with_requested(IoUringCapability::ProvidedGroups, true)
                .with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested multishot receive should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached multishot receive outcome should remain observable");
            assert_eq!(first, second);
            if reactor.provided_group_probe.get().copied() == Some(IoUringProbeOutcome::Supported) {
                assert_eq!(reactor.multishot_recv_probe.get().copied(), Some(first));
            } else {
                assert_eq!(first, IoUringProbeOutcome::Dependency);
                assert!(reactor.multishot_recv_probe.get().is_none());
            }
        }

        #[test]
        fn multishot_accept_capability_probe_is_gated_and_cached() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::MultishotAccept;
            let forced = IoUringCapabilityPolicy::new()
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            assert!(reactor.capability_probes(forced)[capability.index()].is_none());
            assert!(reactor.multishot_accept_probe.get().is_none());

            let requested = IoUringCapabilityPolicy::new().with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested multishot accept should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached multishot accept outcome should remain observable");
            assert_eq!(first, second);
            assert_eq!(reactor.multishot_accept_probe.get().copied(), Some(first));
        }

        #[test]
        fn sqpoll_capability_probe_is_gated_and_cached() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let capability = IoUringCapability::SqPoll;
            let forced = IoUringCapabilityPolicy::new()
                .with_requested(capability, true)
                .with_forced_off(capability, true);
            assert!(
                reactor.capability_probes(forced)[capability.index()].is_none(),
                "forced-off capability should not be probed"
            );
            assert!(
                reactor.sqpoll_probe.get().is_none(),
                "force-off must precede kernel work"
            );

            let requested = IoUringCapabilityPolicy::new().with_requested(capability, true);
            let first = reactor.capability_probes(requested)[capability.index()]
                .expect("requested SQPOLL should produce one classified outcome");
            let second = reactor.capability_probes(requested)[capability.index()]
                .expect("cached SQPOLL outcome should remain observable");
            assert_eq!(first, second);
            assert_eq!(reactor.sqpoll_probe.get().copied(), Some(first));
        }

        #[test]
        fn test_batched_completion_bookkeeping_preserves_mixed_outcomes() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let readable_token = Token::new(11);
            let cancelled_token = Token::new(12);
            let terminal_token = Token::new(13);
            reactor.bench_seed_registration(readable_token, Interest::READABLE, 101);
            reactor.bench_seed_registration(cancelled_token, Interest::WRITABLE, 102);
            reactor.bench_seed_registration(terminal_token, Interest::READABLE, 103);
            // External cancellation now re-arms the live registration. Give
            // this row the real identity that register() would have captured;
            // the other synthetic rows never reach automatic re-arm.
            reactor
                .state
                .lock()
                .registrations
                .get_mut(&cancelled_token)
                .expect("cancelled registration")
                .fd_identity = fd_identity(reactor.wake_fd.as_raw_fd())
                .expect("live cancellation descriptor identity");

            let mut events = Events::with_capacity(4);
            let count = reactor.bench_process_completion_batch(
                &[
                    (101, libc::POLLIN as i32),
                    (102, -libc::ECANCELED),
                    (103, -libc::EBADF),
                ],
                &mut events,
            );
            assert_eq!(
                count, 2,
                "the readable CQE and the terminal-fd CQE should both emit events"
            );
            assert_eq!(events.len(), 2, "two events should be surfaced");
            assert!(
                events
                    .iter()
                    .any(|event| event.token == readable_token && event.ready.is_readable()),
                "readable completion should surface a readable event",
            );
            assert!(
                events
                    .iter()
                    .any(|event| event.token == terminal_token && event.ready.is_error()),
                "terminal fd (EBADF) must surface an error event so the waiting task wakes \
                 instead of hanging on a silently-removed registration",
            );

            let state = reactor.state.lock();
            assert_eq!(
                state.poll_ops.len(),
                1,
                "only the replacement for the externally cancelled poll remains"
            );
            assert_eq!(
                state.registrations.len(),
                2,
                "terminal fd errors should remove the dead registration",
            );
            assert_eq!(
                state
                    .registrations
                    .get(&readable_token)
                    .and_then(|info| info.active_poll_user_data),
                None,
                "readable completion should clear the active poll slot",
            );
            let rearmed = state
                .registrations
                .get(&cancelled_token)
                .and_then(|info| info.active_poll_user_data)
                .expect("external cancellation re-arms the live registration");
            assert_ne!(rearmed, 102, "the cancelled operation cannot be reused");
            assert_eq!(state.poll_ops.get(&rearmed), Some(&cancelled_token));
            assert!(
                !state.registrations.contains_key(&terminal_token),
                "terminal fd completion should drop the registration",
            );
            drop(state);
            reactor
                .deregister(readable_token)
                .expect("remove readable registration");
            reactor
                .deregister(cancelled_token)
                .expect("cancel replacement poll");
            assert_eq!(reactor.registration_count(), 0);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
        }

        // ======================================================================
        // Registered Buffer Pool Conformance Tests (IOURING-BUF-CONF-001 to IOURING-BUF-CONF-005)
        //
        // These tests validate the behavioral contracts for io_uring registered
        // buffer pools, ensuring proper lifecycle management, error handling,
        // and concurrent operation support as specified in the bead requirements.
        // ======================================================================

        #[test]
        fn iouring_buf_conf_001_buffer_pool_registration() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            // Test successful buffer pool registration
            let buffer_count = 16;
            let buffer_size = 4096;

            reactor
                .register_buffer_pool(buffer_count, buffer_size)
                .expect("buffer pool registration should succeed");

            // Verify pool state after registration
            assert_eq!(
                reactor.total_buffer_count(),
                buffer_count,
                "total buffer count should match registered count"
            );
            assert_eq!(
                reactor.available_buffer_count(),
                buffer_count as usize,
                "all buffers should be initially available"
            );
            assert!(
                !reactor.is_buffer_pool_exhausted(),
                "pool should not be exhausted initially"
            );

            // Test duplicate registration fails
            let err = reactor
                .register_buffer_pool(buffer_count, buffer_size)
                .expect_err("duplicate registration should fail");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

            // Clean up
            reactor
                .unregister_buffer_pool()
                .expect("unregistration should succeed");
        }

        #[test]
        fn iouring_buf_conf_002_pool_exhaustion_handling() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            // Register small pool for exhaustion testing
            let buffer_count = 3;
            let buffer_size = 1024;

            reactor
                .register_buffer_pool(buffer_count, buffer_size)
                .expect("buffer pool registration should succeed");

            // Allocate all buffers
            let mut allocated_buffers = Vec::new();
            for i in 0..buffer_count {
                let buffer_id = reactor
                    .allocate_buffer()
                    .unwrap_or_else(|| panic!("allocation {} should succeed", i));
                allocated_buffers.push(buffer_id);

                assert_eq!(
                    reactor.available_buffer_count(),
                    (buffer_count - 1 - i) as usize,
                    "available count should decrease with each allocation"
                );
            }

            // Verify pool is exhausted
            assert!(
                reactor.is_buffer_pool_exhausted(),
                "pool should be exhausted"
            );
            assert_eq!(
                reactor.available_buffer_count(),
                0,
                "no buffers should be available"
            );

            // Test allocation from exhausted pool
            let exhausted_alloc = reactor.allocate_buffer();
            assert!(
                exhausted_alloc.is_none(),
                "allocation from exhausted pool should return None"
            );

            // Return one buffer and verify allocation works again
            reactor
                .return_buffer(allocated_buffers[0])
                .expect("buffer return should succeed");

            assert!(
                !reactor.is_buffer_pool_exhausted(),
                "pool should not be exhausted after return"
            );
            assert_eq!(
                reactor.available_buffer_count(),
                1,
                "one buffer should be available"
            );

            let realloc = reactor.allocate_buffer();
            assert!(realloc.is_some(), "allocation after return should succeed");

            // Clean up remaining buffers
            for &buffer_id in &allocated_buffers[1..] {
                reactor
                    .return_buffer(buffer_id)
                    .expect("buffer return should succeed");
            }
            if let Some(buffer_id) = realloc {
                reactor
                    .return_buffer(buffer_id)
                    .expect("buffer return should succeed");
            }

            reactor
                .unregister_buffer_pool()
                .expect("unregistration should succeed");
        }

        #[test]
        fn iouring_buf_conf_003_buffer_return_after_completion() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let buffer_count = 8;
            let buffer_size = 2048;

            reactor
                .register_buffer_pool(buffer_count, buffer_size)
                .expect("buffer pool registration should succeed");

            // Simulate I/O completion workflow
            let buffer_id = reactor
                .allocate_buffer()
                .expect("buffer allocation should succeed");

            let initial_available = reactor.available_buffer_count();
            assert_eq!(initial_available, (buffer_count - 1) as usize);

            // Simulate buffer use and return after I/O completion
            reactor
                .return_buffer(buffer_id)
                .expect("buffer return after completion should succeed");

            assert_eq!(
                reactor.available_buffer_count(),
                buffer_count as usize,
                "buffer should be returned to pool after completion"
            );

            // Test invalid buffer return scenarios
            let invalid_buffer = RegisteredBufferId(999);
            let err = reactor
                .return_buffer(invalid_buffer)
                .expect_err("invalid buffer ID should fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            // Test double return
            let buffer_id2 = reactor
                .allocate_buffer()
                .expect("buffer allocation should succeed");

            reactor
                .return_buffer(buffer_id2)
                .expect("first return should succeed");

            let err = reactor
                .return_buffer(buffer_id2)
                .expect_err("double return should fail");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

            reactor
                .unregister_buffer_pool()
                .expect("unregistration should succeed");
        }

        #[test]
        fn iouring_buf_conf_004_concurrent_multi_buffer_ops() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let buffer_count = 32;
            let buffer_size = 4096;

            reactor
                .register_buffer_pool(buffer_count, buffer_size)
                .expect("buffer pool registration should succeed");

            // Simulate concurrent allocation/return pattern
            let mut allocated_buffers = Vec::new();
            let mut returned_buffers = Vec::new();

            // Phase 1: Concurrent allocations
            for i in 0..16 {
                let buffer_id = reactor
                    .allocate_buffer()
                    .unwrap_or_else(|| panic!("allocation {} should succeed", i));
                allocated_buffers.push(buffer_id);
            }

            assert_eq!(
                reactor.available_buffer_count(),
                16,
                "half the buffers should be allocated"
            );

            // Phase 2: Interleaved returns and allocations (simulating concurrent I/O)
            for i in 0..8 {
                // Return a buffer
                let buffer_to_return = allocated_buffers[i];
                reactor
                    .return_buffer(buffer_to_return)
                    .expect("concurrent buffer return should succeed");
                returned_buffers.push(buffer_to_return);

                // Allocate a new buffer
                let new_buffer = reactor
                    .allocate_buffer()
                    .expect("concurrent buffer allocation should succeed");
                allocated_buffers.push(new_buffer);
            }

            // Verify pool integrity after concurrent operations
            assert_eq!(
                reactor.available_buffer_count()
                    + (allocated_buffers.len() - returned_buffers.len()),
                buffer_count as usize,
                "total buffer count should remain consistent"
            );

            // Phase 3: Return all remaining buffers
            for &buffer_id in &allocated_buffers[8..] {
                reactor
                    .return_buffer(buffer_id)
                    .expect("final buffer return should succeed");
            }

            assert_eq!(
                reactor.available_buffer_count(),
                buffer_count as usize,
                "all buffers should be available after cleanup"
            );

            reactor
                .unregister_buffer_pool()
                .expect("unregistration should succeed");
        }

        #[test]
        fn iouring_buf_conf_005_kernel_version_compatibility() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            // Test kernel version compatibility check
            let is_supported = reactor
                .is_buffer_registration_supported()
                .expect("kernel version check should not fail");

            if !is_supported {
                // Test that registration fails with unsupported kernel
                let err = reactor
                    .register_buffer_pool(16, 4096)
                    .expect_err("registration should fail on unsupported kernel");
                assert_eq!(err.kind(), io::ErrorKind::Unsupported);
                return;
            }

            // Test successful registration on supported kernel (5.7+)
            reactor
                .register_buffer_pool(16, 4096)
                .expect("registration should succeed on supported kernel");

            // Verify basic functionality works
            let buffer_id = reactor
                .allocate_buffer()
                .expect("allocation should work on supported kernel");

            reactor
                .return_buffer(buffer_id)
                .expect("return should work on supported kernel");

            reactor
                .unregister_buffer_pool()
                .expect("unregistration should succeed");

            // Test operations on unregistered pool
            let err = reactor.allocate_buffer();
            assert!(
                err.is_none(),
                "allocation without registered pool should return None"
            );

            let invalid_buffer = RegisteredBufferId(0);
            let err = reactor
                .return_buffer(invalid_buffer)
                .expect_err("return without registered pool should fail");
            assert_eq!(err.kind(), io::ErrorKind::NotFound);

            // Test double unregistration
            let err = reactor
                .unregister_buffer_pool()
                .expect_err("double unregistration should fail");
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn test_interest_roundtrip_all_flags_preserved() {
            let interest = Interest::READABLE
                .add(Interest::WRITABLE)
                .add(Interest::PRIORITY)
                .add(Interest::ERROR)
                .add(Interest::HUP);
            let mask = interest_to_poll_mask(interest);
            let roundtrip = poll_mask_to_interest(mask);

            assert!(roundtrip.is_readable());
            assert!(roundtrip.is_writable());
            assert!(roundtrip.is_priority());
            assert!(roundtrip.is_error());
            assert!(roundtrip.is_hup());
        }

        #[test]
        fn test_interest_roundtrip_empty_is_none() {
            let mask = interest_to_poll_mask(Interest::NONE);
            let roundtrip = poll_mask_to_interest(mask);
            assert!(roundtrip.is_empty());
        }

        #[test]
        fn test_poll_mask_maps_rdhup_to_hup() {
            let roundtrip = poll_mask_to_interest(libc::POLLRDHUP as u32);
            assert!(roundtrip.is_hup(), "POLLRDHUP must surface as HUP interest");
        }

        fn active_poll_user_data_for_token(reactor: &IoUringReactor, token: Token) -> Option<u64> {
            reactor
                .state
                .lock()
                .registrations
                .get(&token)
                .and_then(|info| info.active_poll_user_data)
        }

        pub(super) fn tracked_poll_op_count(reactor: &IoUringReactor) -> usize {
            reactor.state.lock().poll_ops.len()
        }

        fn fill_submission_queue(ring: &mut IoUring) {
            let mut user_data = 1_000_000_u64;
            loop {
                let entry = opcode::Nop::new().build().user_data(user_data);
                // SAFETY: NOP entries have no external buffers or fd lifetimes.
                let pushed = unsafe { ring.submission().push(&entry) };
                if pushed.is_err() {
                    break;
                }
                user_data = user_data.wrapping_add(1);
            }
        }

        #[test]
        fn test_register_modify_deregister_tracks_count() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(7);

            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");
            assert_eq!(reactor.registration_count(), 1);

            reactor
                .modify(key, Interest::WRITABLE)
                .expect("modify should succeed");

            reactor.deregister(key).expect("deregister should succeed");
            assert_eq!(reactor.registration_count(), 0);
        }

        /// asupersync-ttg5bg: descriptor uniqueness is an O(1) map lookup and
        /// the map is released on deregister, on the closed-fd prune in
        /// `modify`, and on a terminal completion, so the number can be
        /// registered afresh under a new token each time.
        #[test]
        fn test_register_duplicate_fd_rejected_until_bookkeeping_released() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            reactor
                .register(&left, Token::new(21), Interest::READABLE)
                .expect("first registration should succeed");
            let err = reactor
                .register(&left, Token::new(22), Interest::WRITABLE)
                .expect_err("same fd under a second token must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(reactor.registration_count(), 1);

            reactor
                .deregister(Token::new(21))
                .expect("deregister should succeed");
            reactor
                .register(&left, Token::new(22), Interest::WRITABLE)
                .expect("fd registers again once its bookkeeping is released");
            assert_eq!(reactor.registration_count(), 1);

            let terminal_token = Token::new(23);
            reactor.bench_seed_registration(terminal_token, Interest::READABLE, 4_001);
            let mut events = Events::with_capacity(4);
            let count =
                reactor.bench_process_completion_batch(&[(4_001, -libc::EBADF)], &mut events);
            assert_eq!(count, 1, "terminal completion surfaces one error event");
            assert_eq!(
                reactor.registration_count(),
                1,
                "terminal cleanup drops only the dead registration"
            );
            reactor
                .register(&_right, Token::new(24), Interest::READABLE)
                .expect("an unrelated fd still registers after terminal cleanup");

            reactor
                .deregister(Token::new(22))
                .expect("deregister should succeed");
            reactor
                .deregister(Token::new(24))
                .expect("deregister should succeed");
            assert_eq!(reactor.registration_count(), 0);
        }

        /// asupersync-ttg5bg: a re-arm no longer re-runs the SQE-injection
        /// validator; it compares one `fstat` against the identity captured at
        /// registration, so a descriptor number closed and reused by another
        /// file is pruned exactly like a closed one.
        #[test]
        fn test_modify_detects_reused_fd_number_and_prunes() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (old_sock, _old_peer) = UnixStream::pair().expect("unix stream pair");
            let (new_sock, _new_peer) = UnixStream::pair().expect("second unix stream pair");
            // SAFETY: dup creates a fresh descriptor number this test owns.
            let stale_fd = unsafe { libc::dup(old_sock.as_raw_fd()) };
            assert!(stale_fd >= 0, "dup should succeed");
            let key = Token::new(606);
            reactor
                .register(&RawFdSource(stale_fd), key, Interest::READABLE)
                .expect("register should succeed");

            // SAFETY: `stale_fd` is owned by this test. dup2 atomically closes
            // it and maps another open socket onto the same number, which
            // reproduces fd reuse without an explicit close. A separate close
            // would leave a window in which a concurrent test could be handed
            // the freed number, and dup2 would then silently close that fd.
            assert_eq!(
                unsafe { libc::dup2(new_sock.as_raw_fd(), stale_fd) },
                stale_fd,
                "dup2 should reuse the stale fd number"
            );

            let err = reactor
                .modify(key, Interest::WRITABLE)
                .expect_err("re-arm on a reused fd number must fail");
            assert_eq!(err.raw_os_error(), Some(libc::EBADF));
            assert_eq!(
                reactor.registration_count(),
                0,
                "reused fd number must be pruned from bookkeeping"
            );
            reactor
                .register(&RawFdSource(stale_fd), Token::new(607), Interest::READABLE)
                .expect("the reused number registers afresh after the prune");
            reactor
                .deregister(Token::new(607))
                .expect("deregister should succeed");
            // SAFETY: this test owns the duplicated descriptor number.
            let _ = unsafe { libc::close(stale_fd) };
        }

        #[test]
        fn test_register_duplicate_token_returns_already_exists() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(1);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");
            let err = reactor
                .register(&left, key, Interest::READABLE)
                .expect_err("duplicate token should error");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_register_rejects_reserved_token_values() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            reactor
                .register(&left, Token::new(7), Interest::READABLE)
                .expect("register should succeed");
            assert!(
                active_poll_user_data_for_token(&reactor, Token::new(7)).is_some_and(|user_data| {
                    user_data != WAKE_USER_DATA && user_data != REMOVE_USER_DATA
                }),
                "tracked poll user_data must avoid internal sentinel values"
            );
            reactor
                .deregister(Token::new(7))
                .expect("deregister should succeed");
        }

        #[test]
        fn test_register_invalid_fd_fails_and_does_not_track_registration() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let invalid = RawFdSource(-1);
            let err = reactor
                .register(&invalid, Token::new(404), Interest::READABLE)
                .expect_err("invalid fd registration should fail");
            assert_eq!(err.raw_os_error(), Some(libc::EBADF));
            assert_eq!(reactor.registration_count(), 0);
        }

        #[test]
        fn test_deregister_unknown_token_returns_not_found() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let err = reactor
                .deregister(Token::new(999))
                .expect_err("unknown token should error");
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn test_modify_closed_fd_prunes_stale_registration() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(505);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");
            assert_eq!(reactor.registration_count(), 1);

            drop(left);
            let err = reactor
                .modify(key, Interest::WRITABLE)
                .expect_err("modify should fail for closed fd");
            assert!(matches!(
                err.raw_os_error(),
                Some(libc::EBADF | libc::ENOENT)
            ));
            assert_eq!(
                reactor.registration_count(),
                0,
                "closed fd should be pruned from bookkeeping after failed modify"
            );

            let err = reactor
                .deregister(key)
                .expect_err("pruned registration should be absent");
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn test_poll_ignores_internal_poll_remove_completions() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            reactor
                .submit_poll_remove(9090, false)
                .expect("poll remove submission should succeed");

            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("poll should succeed");
            assert!(
                events.is_empty(),
                "internal poll-remove completion must not surface as a user event"
            );
        }

        #[test]
        fn test_poll_ignores_cancelled_poll_cqe_for_registered_token() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(2024);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");
            let active_poll_user_data =
                active_poll_user_data_for_token(&reactor, key).expect("active poll user_data");

            // Cancel the in-flight poll op for this token. io_uring reports
            // the cancelled CQE with the original token user_data.
            reactor
                .submit_poll_remove(active_poll_user_data, false)
                .expect("poll remove submission should succeed");

            let mut saw_error = false;
            let mut events = Events::with_capacity(8);
            for _ in 0..4 {
                reactor
                    .poll(&mut events, Some(Duration::from_millis(25)))
                    .expect("poll should succeed");
                if events
                    .iter()
                    .any(|event| event.token == key && event.ready.is_error())
                {
                    saw_error = true;
                    break;
                }
            }

            assert!(
                !saw_error,
                "canceled poll CQE must not surface as ERROR readiness for live token"
            );

            // A later modify remains valid after automatic cancellation recovery.
            reactor
                .modify(key, Interest::READABLE)
                .expect("re-arm after cancellation should succeed");
            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_poll_ignores_stale_completion_for_deregistered_token() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            // Keep at least one real registration so poll() does not take the
            // empty-registrations fast path.
            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let live = Token::new(11);
            reactor
                .register(&left, live, Interest::READABLE)
                .expect("register live token should succeed");

            let raw_fd = reactor.wake_fd.as_raw_fd();
            let unknown = PollRequest {
                raw_fd,
                interest: Interest::READABLE,
                fd_identity: fd_identity(raw_fd).expect("wake descriptor identity"),
            };
            reactor
                .ring
                .lock()
                .submit_poll_add(4242, &unknown)
                .expect("unknown poll add should succeed");
            reactor.wake().expect("wake should succeed");

            let mut stale_seen = false;
            let mut events = Events::with_capacity(16);
            for _ in 0..4 {
                reactor
                    .poll(&mut events, Some(Duration::from_millis(50)))
                    .expect("poll should succeed");
                if !events.is_empty() {
                    stale_seen = true;
                    break;
                }
            }

            assert!(
                !stale_seen,
                "unknown completion user_data must not surface as a user event"
            );

            reactor
                .deregister(live)
                .expect("deregister live token should succeed");
        }

        #[test]
        fn test_poll_timeout_returns_zero_events() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(303);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");

            let mut events = Events::with_capacity(8);
            let count = reactor
                .poll(&mut events, Some(Duration::from_millis(10)))
                .expect("poll timeout should not error");
            assert_eq!(count, 0, "timeout poll should return zero events");
            assert!(events.is_empty(), "timeout poll should not emit events");

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_modify_same_interest_while_armed_is_noop() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(404);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");

            let original_user_data =
                active_poll_user_data_for_token(&reactor, key).expect("active poll user_data");
            let original_op_count = tracked_poll_op_count(&reactor);

            reactor
                .modify(key, Interest::READABLE)
                .expect("same-interest modify should succeed");

            assert_eq!(
                active_poll_user_data_for_token(&reactor, key),
                Some(original_user_data),
                "same-interest modify while already armed must not churn the in-flight poll"
            );
            assert_eq!(
                tracked_poll_op_count(&reactor),
                original_op_count,
                "same-interest modify must not create duplicate in-flight polls"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_stale_completion_guard_allocator_skips_reserved_and_live_reuse() {
            let mut state = ReactorState::new();
            state.next_poll_user_data = WAKE_USER_DATA;
            state.poll_ops.insert(1, Token::new(1));

            let allocated = state
                .allocate_poll_user_data()
                .expect("allocator should skip reserved and live ids after wrap");
            assert_eq!(
                allocated, 2,
                "allocator must skip WAKE, REMOVE, zero, and live poll ids"
            );
        }

        #[test]
        fn test_stale_completion_guard_rearm_preserves_live_poll() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let token = Token::new(606);
            let stale_user_data = 70_001;
            let live_user_data = 70_002;
            reactor.bench_seed_registration(token, Interest::READABLE, stale_user_data);

            {
                let mut state = reactor.state.lock();
                state.poll_ops.remove(&stale_user_data);
                state.poll_ops.insert(live_user_data, token);
                let info = state
                    .registrations
                    .get_mut(&token)
                    .expect("seeded registration must exist");
                info.active_poll_user_data = Some(live_user_data);
            }

            let mut events = Events::with_capacity(4);
            let emitted = reactor.bench_process_completion_batch(
                &[(stale_user_data, i32::from(libc::POLLIN))],
                &mut events,
            );
            assert_eq!(
                emitted, 0,
                "stale old poll completion must not emit readiness"
            );
            assert!(
                events.is_empty(),
                "stale old poll completion must not enqueue events"
            );
            assert_eq!(
                active_poll_user_data_for_token(&reactor, token),
                Some(live_user_data),
                "stale old poll completion must not clear the rearmed live poll"
            );
            assert_eq!(
                tracked_poll_op_count(&reactor),
                1,
                "only the rearmed live poll should remain tracked"
            );

            let emitted = reactor.bench_process_completion_batch(
                &[(live_user_data, i32::from(libc::POLLIN))],
                &mut events,
            );
            assert_eq!(
                emitted, 1,
                "live rearmed completion must still emit readiness"
            );
            assert_eq!(events.len(), 1);
            assert_eq!(events.iter().next().expect("event").token, token);
            assert_eq!(
                active_poll_user_data_for_token(&reactor, token),
                None,
                "live completion must disarm after emitting readiness"
            );
        }

        #[test]
        fn test_stale_completion_guard_unknown_preserves_live_poll_bookkeeping() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let token = Token::new(707);
            let live_user_data = 80_001;
            let unknown_user_data = 80_002;
            reactor.bench_seed_registration(token, Interest::READABLE, live_user_data);

            let mut events = Events::with_capacity(4);
            let emitted = reactor.bench_process_completion_batch(
                &[(unknown_user_data, i32::from(libc::POLLIN))],
                &mut events,
            );
            assert_eq!(emitted, 0, "unknown completion must not emit readiness");
            assert!(
                events.is_empty(),
                "unknown completion must not enqueue events"
            );
            assert_eq!(
                active_poll_user_data_for_token(&reactor, token),
                Some(live_user_data),
                "unknown completion must not clear live registration state"
            );
            assert_eq!(
                tracked_poll_op_count(&reactor),
                1,
                "unknown completion must not perturb tracked poll count"
            );
        }

        #[test]
        fn test_poll_readiness_disarms_until_modify_rearms() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            let key = Token::new(5150);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");

            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");

            let mut events = Events::with_capacity(8);
            let count = reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll should surface readability");
            assert_eq!(count, 1, "first readiness should surface exactly once");
            assert_eq!(
                active_poll_user_data_for_token(&reactor, key),
                None,
                "readiness completion must disarm the registration until the task rearms it"
            );

            events.clear();
            let count = reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("disarmed poll should still succeed");
            assert_eq!(count, 0, "disarmed registration must not auto-rearm itself");
            assert!(
                events.is_empty(),
                "disarmed registration must not emit duplicate events"
            );

            reactor
                .modify(key, Interest::READABLE)
                .expect("modify should rearm the readiness source");
            assert!(
                active_poll_user_data_for_token(&reactor, key).is_some(),
                "modify should install a fresh active poll"
            );

            events.clear();
            let count = reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("rearmed poll should observe unread data");
            assert_eq!(
                count, 1,
                "rearm should surface the still-readable socket again"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        /// br-asupersync-zft20e: regression. A concurrent wake() between
        /// store(false) and drain_wake_fd() must not be silently absorbed.
        /// We simulate the race deterministically: pre-write to eventfd to
        /// stand in for a wake whose pending flag was just set, then arrange
        /// poll() to drain it. After the cycle, wake_pending must be false
        /// (the recovery re-write triggers another wake CQE that resets it)
        /// or the eventfd must have data so the rearmed poll will fire.
        #[test]
        fn test_wake_pending_recovery_after_drain_race() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            // Manually simulate the race: set wake_pending=true and write to
            // eventfd as a "concurrent wake() that already happened". Then
            // perform the poll cycle. After the cycle either: (a) the
            // recovery code re-published a write so the next poll fires, or
            // (b) wake_pending is false so future wake() calls go through.
            // Either way no wake is silently lost.
            reactor.wake().expect("seed wake should succeed");
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll should consume the seeded wake");
            assert!(
                events.is_empty(),
                "wake completion must not surface as readiness"
            );
            // Now issue wake() again. With the bug, wake_pending could be
            // stuck true (if a race had absorbed a prior write). Without the
            // bug, this wake() must result in either (i) wake_pending was
            // false and now true with eventfd>0, or (ii) wake_pending was
            // already true because recovery re-wrote, in which case the
            // next poll consumes it cleanly.
            reactor.wake().expect("subsequent wake should succeed");
            events.clear();
            reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("subsequent poll should observe the wake");
            assert!(events.is_empty(), "wake completion must remain non-event");
            // Final invariant: a fresh wake must always be deliverable.
            reactor.wake().expect("final wake should succeed");
            events.clear();
            reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("final poll should not error");
            assert!(events.is_empty());
        }

        #[test]
        fn wake_completion_rearms_before_another_poller_can_take_the_ring() {
            use std::sync::{Arc, mpsc};

            let Some(reactor) = new_or_skip() else {
                return;
            };
            let reactor = Arc::new(reactor);
            let watchdog = Duration::from_secs(10);
            let (consumed_tx, consumed_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            *reactor.before_wake_rearm.lock() = Some(Box::new(move || {
                // This hook runs only after a real one-shot wake completion
                // was dequeued and its eventfd drained, but before rearm.
                consumed_tx.send(()).expect("report consumed wake");
                resume_rx.recv_timeout(watchdog).expect("resume rearm");
            }));
            reactor.wake().expect("queue first wake");

            std::thread::scope(|scope| {
                let polling = scope.spawn(|| {
                    let mut events = Events::with_capacity(4);
                    let count = reactor.poll(&mut events, Some(watchdog));
                    (count, events.is_empty())
                });
                let consumed = consumed_rx.recv_timeout(watchdog);
                // A competing poller used to acquire this lock and enter a
                // blocking wait with no wake poll, preventing the first one
                // from reacquiring the lock to rearm it.
                let retained_ring = reactor.ring.try_lock().is_none();
                let _ = resume_tx.send(());
                let result = polling.join().expect("first poller panicked");
                assert!(consumed.is_ok(), "wake was not consumed: {consumed:?}");
                assert!(
                    retained_ring,
                    "the disarmed interval exposed the ring to another poller"
                );
                assert_eq!(result.0.expect("first poll failed"), 0);
                assert!(result.1, "internal wake became user readiness");
            });

            // Now establish an actual blocking poll on the rearmed ring and
            // prove a fresh wake interrupts it, without relying on a sleep
            // to guess when the poller entered the kernel wait.
            let (done_tx, done_rx) = mpsc::channel();
            std::thread::scope(|scope| {
                let polling = scope.spawn(|| {
                    let mut events = Events::with_capacity(4);
                    let result = reactor.poll(&mut events, Some(watchdog * 2));
                    let _ = done_tx.send(());
                    (result, events.is_empty())
                });
                let start = std::time::Instant::now();
                let entered = loop {
                    if reactor.ring.try_lock().is_none() {
                        break true;
                    }
                    if start.elapsed() >= watchdog {
                        break false;
                    }
                    std::thread::yield_now();
                };
                reactor.wake().expect("interrupt the next poller");
                let completed = done_rx.recv_timeout(watchdog);
                let result = polling.join().expect("second poller panicked");
                assert!(entered, "second poller never acquired the ring");
                assert!(
                    completed.is_ok(),
                    "fresh wake did not interrupt the poll: {completed:?}"
                );
                assert_eq!(result.0.expect("second poll failed"), 0);
                assert!(result.1);
            });
            assert!(!reactor.wake_rearm_needed.load(Ordering::Acquire));
        }

        #[test]
        fn failed_wake_rearm_preserves_ready_events_and_refuses_an_unwakeable_wait() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            let token = Token::new(71);
            reactor
                .register(&left, token, Interest::READABLE)
                .expect("register read");
            submit_registered(&reactor);
            std::io::Write::write_all(&mut right, b"ready").expect("publish readable data");
            reactor.wake().expect("queue wake completion");
            {
                // Wait for both actual kernel completions without dequeuing
                // either: the fault must share a batch with useful readiness.
                let ring = reactor.ring.lock();
                let timeout = types::Timespec::new().sec(10);
                let args = types::SubmitArgs::new().timespec(&timeout);
                ring.submitter()
                    .submit_with_args(2, &args)
                    .expect("two kernel completions");
            }
            reactor.fail_wake_rearm.store(true, Ordering::Release);
            let mut events = Events::with_capacity(4);
            assert_eq!(
                reactor
                    .poll(&mut events, Some(Duration::ZERO))
                    .expect("deliver dequeued readiness"),
                1,
            );
            assert_eq!(events.iter().next().unwrap().token, token);
            assert!(events.iter().next().unwrap().is_readable());
            assert!(reactor.wake_rearm_needed.load(Ordering::Acquire));

            let error = reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect_err("a failed retry must not continue into a wait");
            assert_eq!(error.to_string(), "injected wake poll rearm failure");
            assert!(events.is_empty());
            assert!(reactor.wake_rearm_needed.load(Ordering::Acquire));

            reactor.fail_wake_rearm.store(false, Ordering::Release);
            reactor.wake().expect("queue wake while rearm is pending");
            assert_eq!(
                reactor
                    .poll(&mut events, Some(Duration::from_secs(10)))
                    .expect("repair and consume retained wake"),
                0,
            );
            assert!(!reactor.wake_rearm_needed.load(Ordering::Acquire));
            reactor.deregister(token).expect("release registration");
            assert_eq!(reactor.registration_count(), 0);
        }

        #[test]
        fn test_wake_coalesces_eventfd_notifications() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            submit_registered(&reactor);
            for _ in 0..32 {
                reactor.wake().expect("wake should succeed");
            }

            let mut counter = 0_u64;
            let n = unsafe {
                libc::read(
                    reactor.wake_fd.as_raw_fd(),
                    (&raw mut counter).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            assert_eq!(
                n,
                i32::try_from(std::mem::size_of::<u64>()).expect("u64 size fits in i32") as isize,
                "eventfd read should return a full counter"
            );
            assert_eq!(
                counter, 1,
                "multiple wake() calls should collapse into a single pending eventfd tick"
            );

            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("poll should consume stale wake completion");
            assert!(
                events.is_empty(),
                "wake completions must not surface as readiness"
            );

            reactor.wake().expect("wake after drain should succeed");
            let n = unsafe {
                libc::read(
                    reactor.wake_fd.as_raw_fd(),
                    (&raw mut counter).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            assert_eq!(
                n,
                i32::try_from(std::mem::size_of::<u64>()).expect("u64 size fits in i32") as isize,
                "eventfd read should still succeed after drain"
            );
            assert_eq!(
                counter, 1,
                "reactor must remain wakeable after clearing the pending flag"
            );
        }

        #[test]
        fn test_rearm_wake_poll_flushes_full_submission_queue() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            {
                let mut ring = reactor.ring.lock();
                fill_submission_queue(&mut ring);
            }

            reactor
                .rearm_wake_poll(&mut reactor.ring.lock())
                .expect("wake rearm should flush and retry when the SQ is full");

            let mut events = Events::with_capacity(8);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("poll should drain synthetic SQEs after wake rearm");
            assert!(
                events.is_empty(),
                "synthetic NOP completions must not surface as readiness"
            );
        }

        #[test]
        fn test_submit_poll_add_flushes_full_submission_queue() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            {
                let mut ring = reactor.ring.lock();
                fill_submission_queue(&mut ring);
            }

            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            let request = PollRequest {
                raw_fd: left.as_raw_fd(),
                interest: Interest::READABLE,
                fd_identity: fd_identity(left.as_raw_fd()).expect("poll descriptor identity"),
            };
            reactor
                .ring
                .lock()
                .submit_poll_add(77_777, &request)
                .expect("poll add should flush and retry when the SQ is full");
            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");

            let mut events = Events::with_capacity(8);
            reactor
                .poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll should drain synthetic SQEs after poll add retry");
            assert!(
                events.is_empty(),
                "unknown completion user_data must not surface as readiness"
            );
        }

        #[test]
        fn test_submit_poll_remove_flushes_full_submission_queue() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            {
                let mut ring = reactor.ring.lock();
                fill_submission_queue(&mut ring);
            }

            reactor
                .submit_poll_remove(90_909, false)
                .expect("poll remove should flush and retry when the SQ is full");

            let mut events = Events::with_capacity(8);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("poll should drain synthetic SQEs after poll remove retry");
            assert!(
                events.is_empty(),
                "synthetic poll-remove completions must not surface as readiness"
            );
        }

        // ======================================================================
        // Persistent EDGE_TRIGGERED registrations (asupersync-ubwvb0)
        //
        // A persistent edge registration is one multishot poll. These tests pin
        // that a new edge after a drain is delivered without modify, that modify
        // and deregister cancel the multishot poll in the kernel, that one-shot
        // registrations are unchanged, and the CQE-flag bookkeeping.
        // ======================================================================

        /// `IORING_CQE_F_MORE` (include/uapi/linux/io_uring.h).
        const CQE_F_MORE: u32 = 1 << 1;
        /// Longest wait for a completion or an event a test says must arrive.
        pub(super) const EDGE_WAIT: Duration = Duration::from_secs(2);
        /// Window in which a test says nothing may be delivered.
        pub(super) const EDGE_QUIET: Duration = Duration::from_millis(150);

        pub(super) fn edge_interest() -> Interest {
            Interest::READABLE | Interest::EDGE_TRIGGERED
        }

        /// A reactor for a live-kernel edge test, or `None`, said on stderr, when
        /// the host has no io_uring or its kernel rejects multishot poll. Any
        /// other probe outcome fails the test instead of skipping it. A lane
        /// that has to prove something sets `ASUPERSYNC_REQUIRE_IO_URING=1`,
        /// which makes `skip` fail the test.
        pub(super) fn edge_reactor_or_skip() -> Option<IoUringReactor> {
            let reactor = new_or_skip()?;
            match reactor.multishot_poll_probe_outcome() {
                IoUringProbeOutcome::Supported => Some(reactor),
                IoUringProbeOutcome::Unsupported => {
                    skip(format_args!("the kernel rejects IORING_POLL_ADD_MULTI"));
                    None
                }
                outcome => panic!("the multishot poll probe did not complete: {outcome:?}"),
            }
        }

        /// A connected pair whose first end, the one registered, is nonblocking.
        pub(super) fn nonblocking_pair() -> (UnixStream, UnixStream) {
            let (local, peer) = UnixStream::pair().expect("unix stream pair");
            local
                .set_nonblocking(true)
                .expect("the registered end should become nonblocking");
            (local, peer)
        }

        /// Reads until the stream would block; returns the bytes read.
        pub(super) fn drain_readable(stream: &UnixStream) -> usize {
            let mut reader = stream;
            let mut buffer = [0_u8; 64];
            let mut total = 0;
            loop {
                match std::io::Read::read(&mut reader, &mut buffer) {
                    Ok(0) => return total,
                    Ok(read) => total += read,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return total,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => panic!("drain read failed: {err}"),
                }
            }
        }

        /// Readiness `poll` delivers for `token` within `window`, in short
        /// slices; with `until_first` it stops at the first slice that had any.
        pub(super) fn readiness_for(
            reactor: &IoUringReactor,
            token: Token,
            window: Duration,
            until_first: bool,
        ) -> Vec<Interest> {
            let deadline = std::time::Instant::now() + window;
            let mut events = Events::with_capacity(16);
            let mut seen = Vec::new();
            while std::time::Instant::now() < deadline {
                reactor
                    .poll(&mut events, Some(Duration::from_millis(20)))
                    .expect("poll should succeed");
                seen.extend(
                    events
                        .iter()
                        .filter(|event| event.token == token)
                        .map(|event| event.ready),
                );
                if until_first && !seen.is_empty() {
                    break;
                }
            }
            seen
        }

        /// One poll cycle without a wait: this thread arms the wake poll and
        /// submits what was registered. Nothing may be ready yet.
        pub(super) fn submit_registered(reactor: &IoUringReactor) {
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("submit the requested polls");
            assert!(events.is_empty(), "nothing is ready yet: {events:?}");
            assert!(reactor.poll_requests.lock().is_empty());
        }

        /// One poll cycle in which the kernel refuses the poll of `token`: the
        /// task gets one ERROR event, and its next `modify` the reason.
        fn assert_refused(reactor: &IoUringReactor, token: Token) {
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("a refused poll is reported, not lost in an error");
            assert_eq!(events.len(), 1, "{events:?}");
            let event = events.iter().next().expect("one event");
            assert_eq!(event.token, token);
            assert!(event.is_error());
            assert_eq!(active_poll_user_data_for_token(reactor, token), None);
            let error = reactor
                .modify(token, edge_interest())
                .expect_err("the retry learns why");
            assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
            assert_eq!(active_poll_user_data_for_token(reactor, token), None);
        }

        /// Reads completions straight off the ring, bypassing `poll`, until the
        /// first one for `user_data` (with `last_only`, the first one without
        /// `IORING_CQE_F_MORE`) or until `EDGE_WAIT` passes. Completions of
        /// other requests that are read along the way are dropped.
        fn raw_cqe_for(
            reactor: &IoUringReactor,
            user_data: u64,
            last_only: bool,
        ) -> Option<(i32, u32)> {
            let deadline = std::time::Instant::now() + EDGE_WAIT;
            while std::time::Instant::now() < deadline {
                let mut ring = reactor.ring.lock();
                let slice = types::Timespec::new().nsec(20_000_000);
                let args = types::SubmitArgs::new().timespec(&slice);
                if let Err(err) = ring.submitter().submit_with_args(1, &args) {
                    assert!(
                        matches!(err.raw_os_error(), Some(libc::ETIME | libc::EINTR)),
                        "waiting for a completion failed: {err}"
                    );
                }
                let found = ring
                    .completion()
                    .find(|cqe| {
                        let ends = !cqueue::more(cqe.flags());
                        cqe.user_data() == user_data && (ends || !last_only)
                    })
                    .map(|cqe| (cqe.result(), cqe.flags()));
                if found.is_some() {
                    return found;
                }
            }
            None
        }

        pub(super) fn readable_seen(seen: &[Interest]) -> bool {
            seen.iter().any(Interest::is_readable)
        }

        #[test]
        fn test_poll_mask_and_mode_only_change_for_edge_interests() {
            let epollet = libc::EPOLLET as u32;
            assert_eq!(interest_to_poll_mask(Interest::READABLE) & epollet, 0);
            assert_eq!(interest_to_poll_mask(Interest::SOCKET) & epollet, 0);
            assert_ne!(interest_to_poll_mask(edge_interest()) & epollet, 0);
            assert_eq!(
                poll_mask_to_interest(interest_to_poll_mask(edge_interest())),
                poll_mask_to_interest(interest_to_poll_mask(Interest::READABLE)),
                "the EPOLLET request bit never reads back as readiness"
            );

            assert!(is_multishot(edge_interest()));
            assert!(!is_multishot(Interest::READABLE));
            assert!(!is_multishot(Interest::READABLE | Interest::ONESHOT));
            assert!(
                !is_multishot(edge_interest() | Interest::ONESHOT),
                "EDGE_TRIGGERED | ONESHOT stays single-shot, like EPOLLET | EPOLLONESHOT"
            );
            assert!(cqueue::more(CQE_F_MORE));
        }

        #[test]
        fn test_oneshot_registration_stays_single_shot() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_001);
            reactor
                .register(&left, key, Interest::READABLE)
                .expect("register should succeed");
            assert!(
                reactor.multishot_poll_probe.get().is_none(),
                "a one-shot registration never runs the multishot probe"
            );
            let oneshot = active_poll_user_data_for_token(&reactor, key).expect("armed poll");
            submit_registered(&reactor);

            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");
            let (result, flags) = raw_cqe_for(&reactor, oneshot, false)
                .expect("the one-shot poll should complete within the wait");
            assert!(
                poll_mask_to_interest(u32::try_from(result).expect("readiness mask")).is_readable(),
                "the one-shot poll reports read readiness, got {result}"
            );
            assert!(
                !cqueue::more(flags),
                "a one-shot poll's first completion is also its last"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_edge_registration_redelivers_after_drain_without_modify() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_002);
            reactor
                .register(&left, key, edge_interest())
                .expect("an edge registration should be accepted");
            let armed = active_poll_user_data_for_token(&reactor, key).expect("multishot poll");

            std::io::Write::write_all(&mut right, b"x").expect("first write should succeed");
            let first = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&first),
                "the first edge must be delivered, saw {first:?}"
            );
            assert_eq!(drain_readable(&left), 1, "the drain reads the first byte");

            let idle = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(
                idle.is_empty(),
                "a drained edge registration must stay quiet until a new edge, saw {idle:?}"
            );

            std::io::Write::write_all(&mut right, b"y").expect("second write should succeed");
            let second = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&second),
                "a new edge after the drain must be delivered without modify, saw {second:?}"
            );
            assert_eq!(
                active_poll_user_data_for_token(&reactor, key),
                Some(armed),
                "both edges must come from the multishot poll armed at registration"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_edge_registration_reports_no_level_readiness_until_modify() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_003);
            reactor
                .register(&left, key, edge_interest())
                .expect("an edge registration should be accepted");
            let first_poll = active_poll_user_data_for_token(&reactor, key).expect("multishot");

            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");
            let first = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&first),
                "the edge must be delivered, saw {first:?}"
            );
            // The byte stays unread. Without a new edge nothing more arrives.
            let idle = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(idle.is_empty(), "an edge is reported once, saw {idle:?}");

            // modify with the same interest replaces the multishot poll, which
            // reports the readiness still present, as epoll's EPOLL_CTL_MOD does.
            reactor
                .modify(key, edge_interest())
                .expect("modify with the same edge interest should succeed");
            let rearmed = active_poll_user_data_for_token(&reactor, key).expect("new multishot");
            assert_ne!(
                rearmed, first_poll,
                "modify must arm a fresh multishot poll"
            );
            let again = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&again),
                "modify must report present readiness, saw {again:?}"
            );
            let settled = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(
                settled.is_empty(),
                "no further edge arrived, saw {settled:?}"
            );
            assert_eq!(
                tracked_poll_op_count(&reactor),
                1,
                "the replaced multishot poll's last completion unmaps it"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_edge_modify_to_oneshot_cancels_the_multishot_poll() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_004);
            reactor
                .register(&left, key, edge_interest())
                .expect("an edge registration should be accepted");
            let multishot = active_poll_user_data_for_token(&reactor, key).expect("multishot");
            submit_registered(&reactor);

            reactor
                .modify(key, Interest::READABLE)
                .expect("modify to one-shot should succeed");
            let oneshot = active_poll_user_data_for_token(&reactor, key).expect("one-shot poll");
            assert_ne!(oneshot, multishot, "modify must replace the multishot poll");
            assert_eq!(
                raw_cqe_for(&reactor, multishot, true).map(|(result, _)| result),
                Some(-libc::ECANCELED),
                "modify must cancel the multishot poll in the kernel"
            );

            std::io::Write::write_all(&mut right, b"x").expect("first write should succeed");
            let first = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&first),
                "the one-shot poll reports, saw {first:?}"
            );
            assert_eq!(
                active_poll_user_data_for_token(&reactor, key),
                None,
                "one-shot readiness disarms the registration"
            );
            std::io::Write::write_all(&mut right, b"y").expect("second write should succeed");
            let quiet = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(
                quiet.is_empty(),
                "after modify to one-shot nothing arrives until the next modify, saw {quiet:?}"
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        #[test]
        fn test_edge_deregister_cancels_the_multishot_poll() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_005);
            reactor
                .register(&left, key, edge_interest())
                .expect("an edge registration should be accepted");
            let multishot = active_poll_user_data_for_token(&reactor, key).expect("multishot");
            submit_registered(&reactor);

            reactor.deregister(key).expect("deregister should succeed");
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            assert_eq!(
                raw_cqe_for(&reactor, multishot, true).map(|(result, _)| result),
                Some(-libc::ECANCELED),
                "deregister must cancel the multishot poll in the kernel"
            );
            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");
            let after = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(
                after.is_empty(),
                "a deregistered source delivered {after:?}"
            );
            drop(left);
        }

        #[test]
        fn test_ended_multishot_poll_is_rearmed_and_keeps_delivering() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };

            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_006);
            reactor
                .register(&left, key, edge_interest())
                .expect("an edge registration should be accepted");
            let original = active_poll_user_data_for_token(&reactor, key).expect("multishot");
            submit_registered(&reactor);

            // Stand in for the kernel ending the multishot poll with readiness,
            // as it does when it cannot post a completion with F_MORE.
            {
                let mut emitted = SmallVec::<[Event; 64]>::new();
                let mut removes = SmallVec::<[u64; 16]>::new();
                let mut state = reactor.state.lock();
                reactor.complete_poll_batch_locked(
                    &mut state,
                    [(original, i32::from(libc::POLLIN), 0)],
                    &mut emitted,
                    &mut removes,
                );
                assert_eq!(emitted.len(), 1, "the last completion still delivers");
                assert!(emitted[0].ready.is_readable());
                assert!(removes.is_empty());
            }
            let rearmed = active_poll_user_data_for_token(&reactor, key).expect("re-armed poll");
            assert_ne!(
                rearmed, original,
                "the re-arm submits a fresh multishot poll"
            );
            assert_eq!(tracked_poll_op_count(&reactor), 1);
            // Only the end was simulated, so the original request is still live.
            reactor
                .submit_poll_remove(original, true)
                .expect("cancelling the original poll should succeed");

            std::io::Write::write_all(&mut right, b"x").expect("write should succeed");
            let edge = readiness_for(&reactor, key, EDGE_WAIT, true);
            assert!(
                readable_seen(&edge),
                "the re-armed poll delivers, saw {edge:?}"
            );
            assert_eq!(
                active_poll_user_data_for_token(&reactor, key),
                Some(rearmed)
            );

            reactor.deregister(key).expect("deregister should succeed");
        }

        fn assert_cancelled_poll_is_rearmed_without_error_or_spin(
            reactor: &IoUringReactor,
            interest: Interest,
        ) {
            let (left, mut right) = nonblocking_pair();
            let key = Token::new(8_008);
            let multishot = is_multishot(interest);
            reactor
                .register(&left, key, interest)
                .expect("registration should be accepted");
            let original = active_poll_user_data_for_token(reactor, key).expect("armed poll");
            submit_registered(reactor);

            // Cancel the real kernel request without retiring its registration.
            // Its final ECANCELED is equivalent to an external cancellation.
            reactor
                .submit_poll_remove(original, multishot)
                .expect("the kernel should accept cancellation");
            let deadline = std::time::Instant::now() + EDGE_WAIT;
            let mut events = Events::with_capacity(8);
            let rearmed = loop {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the cancelled poll {original} for {key:?} was not re-armed"
                );
                reactor
                    .poll(&mut events, Some(Duration::from_millis(20)))
                    .expect("poll should consume the cancellation");
                assert!(
                    events.is_empty(),
                    "cancellation must not become socket readiness: {events:?}"
                );
                if let Some(active) = active_poll_user_data_for_token(reactor, key)
                    && active != original
                {
                    break active;
                }
            };
            assert_eq!(tracked_poll_op_count(reactor), 1);
            assert_eq!(reactor.registration_count(), 1);
            assert_eq!(reactor.state.lock().registrations[&key].interest, interest);

            let idle = readiness_for(reactor, key, EDGE_QUIET, false);
            assert!(
                idle.is_empty(),
                "a re-armed idle socket must stay quiet: {idle:?}"
            );
            for (delivery, byte) in b"xy".iter().copied().enumerate() {
                std::io::Write::write_all(&mut right, &[byte]).expect("write should succeed");
                if delivery > 0 && !multishot {
                    let quiet = readiness_for(reactor, key, EDGE_QUIET, false);
                    assert!(
                        quiet.is_empty(),
                        "a successful one-shot stays disarmed despite new data: {quiet:?}"
                    );
                    assert_eq!(active_poll_user_data_for_token(reactor, key), None);
                    assert_eq!(tracked_poll_op_count(reactor), 0);
                    reactor
                        .modify(key, interest)
                        .expect("explicitly re-arm one-shot");
                    let modified = active_poll_user_data_for_token(reactor, key)
                        .expect("modify arms a fresh poll");
                    assert_ne!(modified, rearmed);
                    assert_ne!(modified, original);
                }
                let ready = readiness_for(reactor, key, EDGE_WAIT, true);
                assert!(
                    readable_seen(&ready) && ready.iter().all(|ready| !ready.is_error()),
                    "the re-armed poll must deliver readiness: {ready:?}"
                );
                if !multishot {
                    assert_eq!(ready.len(), 1, "one-shot delivers once: {ready:?}");
                }
                let mut received = [0_u8; 1];
                std::io::Read::read_exact(&mut &left, &mut received)
                    .expect("read the peer's byte after readiness");
                assert_eq!(received, [byte]);
                assert_eq!(drain_readable(&left), 0);
                let quiet = readiness_for(reactor, key, EDGE_QUIET, false);
                assert!(
                    quiet.is_empty(),
                    "a drained socket must not spin: {quiet:?}"
                );
                if multishot {
                    assert_eq!(
                        active_poll_user_data_for_token(reactor, key),
                        Some(rearmed),
                        "the same multishot poll must deliver both edges without modify"
                    );
                    assert_eq!(tracked_poll_op_count(reactor), 1);
                } else {
                    assert_eq!(active_poll_user_data_for_token(reactor, key), None);
                    assert_eq!(tracked_poll_op_count(reactor), 0);
                    assert!(
                        reactor.multishot_poll_probe.get().is_none(),
                        "one-shot recovery must not require multishot support"
                    );
                }
            }

            reactor.deregister(key).expect("deregister should succeed");
            let after = readiness_for(reactor, key, EDGE_QUIET, false);
            assert!(after.is_empty(), "deregistration must not re-arm: {after:?}");
            assert_eq!(reactor.registration_count(), 0);
            assert_eq!(tracked_poll_op_count(reactor), 0);
            eprintln!(
                "io_uring_cancel_rearm token={key:?} interest={interest:?} \
                 original={original} rearmed={rearmed} deliveries=2 terminal_poll_ops=0"
            );
        }

        #[test]
        fn test_cancelled_multishot_poll_is_rearmed_without_error_or_spin() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            assert_cancelled_poll_is_rearmed_without_error_or_spin(&reactor, edge_interest());
        }

        #[test]
        fn test_cancelled_oneshot_polls_are_rearmed_without_error_or_spin() {
            for interest in [Interest::READABLE, edge_interest() | Interest::ONESHOT] {
                let Some(reactor) = new_or_skip() else {
                    return;
                };
                assert_cancelled_poll_is_rearmed_without_error_or_spin(&reactor, interest);
            }
        }

        #[test]
        fn test_ended_multishot_poll_on_a_changed_descriptor_is_not_rearmed() {
            let Some(reactor) = new_or_skip() else {
                return;
            };

            // A seeded registration names the wake eventfd under a zeroed
            // identity, which a live fstat never matches: to the re-arm the
            // descriptor number now names another file.
            let token = Token::new(8_007);
            reactor.bench_seed_registration(token, edge_interest(), 9_001);
            let mut events = Events::with_capacity(4);
            let count = reactor
                .bench_process_completion_batch(&[(9_001, i32::from(libc::POLLIN))], &mut events);
            assert_eq!(count, 2, "the readiness and an ERROR event");
            assert!(
                events
                    .iter()
                    .any(|event| event.token == token && event.ready.is_readable())
            );
            assert!(
                events
                    .iter()
                    .any(|event| event.token == token && event.ready.is_error())
            );
            assert_eq!(
                reactor.registration_count(),
                0,
                "the stale registration is dropped"
            );
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            assert!(
                reactor.multishot_poll_probe.get().is_none(),
                "no poll was submitted for the changed descriptor"
            );
        }

        #[test]
        fn test_cancelled_oneshot_poll_on_a_changed_descriptor_is_not_rearmed() {
            for interest in [Interest::READABLE, edge_interest() | Interest::ONESHOT] {
                for errno in [libc::ECANCELED, libc::ENOENT] {
                    let Some(reactor) = new_or_skip() else {
                        return;
                    };
                    // As in the multishot identity guard above, the synthetic
                    // identity cannot match the live wake descriptor. Recovery
                    // must not arm a different file under the original token.
                    let token = Token::new(8_009);
                    reactor.bench_seed_registration(token, interest, 9_002);
                    let mut events = Events::with_capacity(4);
                    let count =
                        reactor.bench_process_completion_batch(&[(9_002, -errno)], &mut events);
                    assert_eq!(count, 1, "stale descriptor must wake with ERROR");
                    let event = events.iter().next().expect("descriptor error event");
                    assert_eq!(event.token, token);
                    assert!(event.ready.is_error());
                    assert_eq!(reactor.registration_count(), 0);
                    assert_eq!(tracked_poll_op_count(&reactor), 0);
                    assert!(
                        reactor.multishot_poll_probe.get().is_none(),
                        "no poll was submitted for the changed descriptor"
                    );
                }
            }
        }

        fn seeded_state(token: Token, interest: Interest, user_data: u64) -> ReactorState {
            let mut state = ReactorState::new();
            state.poll_ops.insert(user_data, token);
            state.registrations.insert(
                token,
                RegistrationInfo {
                    raw_fd: -1,
                    interest,
                    active_poll_user_data: Some(user_data),
                    fd_identity: FdIdentity::synthetic(),
                    refusal: None,
                },
            );
            state
        }

        fn apply_batch(
            state: &mut ReactorState,
            completions: &[(u64, i32, u32)],
        ) -> (Vec<Event>, Vec<Token>) {
            let mut events = SmallVec::<[Event; 64]>::new();
            let mut removes = SmallVec::<[u64; 16]>::new();
            let mut ended = SmallVec::<[Token; 4]>::new();
            process_completion_batch_locked(
                state,
                completions.iter().copied(),
                &mut events,
                &mut removes,
                &mut ended,
            );
            assert!(removes.is_empty(), "no terminal descriptor error was fed");
            (events.into_vec(), ended.into_vec())
        }

        #[test]
        fn test_multishot_bookkeeping_keeps_the_poll_armed_until_its_last_completion() {
            let token = Token::new(8_101);
            let readable = i32::from(libc::POLLIN);
            let mut state = seeded_state(token, edge_interest(), 501);

            let (events, ended) = apply_batch(
                &mut state,
                &[(501, readable, CQE_F_MORE), (501, readable, CQE_F_MORE)],
            );
            assert_eq!(
                events.len(),
                2,
                "every multishot completion delivers readiness"
            );
            assert!(
                events
                    .iter()
                    .all(|event| event.token == token && event.ready.is_readable())
            );
            assert!(ended.is_empty());
            assert_eq!(state.registrations[&token].active_poll_user_data, Some(501));
            assert_eq!(state.poll_ops.get(&501), Some(&token));

            // The kernel ended the multishot poll while it still had readiness.
            let (events, ended) = apply_batch(&mut state, &[(501, readable, 0)]);
            assert_eq!(events.len(), 1, "the last completion still delivers");
            assert_eq!(
                ended,
                vec![token],
                "an ended multishot poll is queued for re-arm"
            );
            assert_eq!(state.registrations[&token].active_poll_user_data, None);
            assert!(state.poll_ops.is_empty());

            // A one-shot registration disarms on its completion, as before.
            let oneshot = Token::new(8_102);
            let mut state = seeded_state(oneshot, Interest::READABLE, 502);
            let (events, ended) = apply_batch(&mut state, &[(502, readable, 0)]);
            assert_eq!(events.len(), 1);
            assert!(
                ended.is_empty(),
                "a successful one-shot poll stays disarmed until modify"
            );
            assert_eq!(state.registrations[&oneshot].active_poll_user_data, None);
        }

        #[test]
        fn test_multishot_bookkeeping_ignores_replaced_polls_and_rearms_cancellation() {
            for errno in [libc::ECANCELED, libc::ENOENT] {
                let token = Token::new(8_103);
                let readable = i32::from(libc::POLLIN);
                // 601 is a replaced multishot poll whose cancellation is in flight.
                let mut state = seeded_state(token, edge_interest(), 602);
                state.poll_ops.insert(601, token);

                let (events, ended) = apply_batch(&mut state, &[(601, readable, CQE_F_MORE)]);
                assert!(
                    events.is_empty() && ended.is_empty(),
                    "a replaced poll is stale"
                );
                assert_eq!(
                    state.poll_ops.get(&601),
                    Some(&token),
                    "a replaced multishot poll stays reserved until its last completion"
                );
                let (events, ended) = apply_batch(&mut state, &[(601, -errno, 0)]);
                assert!(events.is_empty() && ended.is_empty());
                assert!(!state.poll_ops.contains_key(&601));
                assert_eq!(state.registrations[&token].active_poll_user_data, Some(602));

                // An external cancellation ends the active poll, not the
                // persistent registration. A duplicate final CQE is stale.
                let (events, ended) =
                    apply_batch(&mut state, &[(602, -errno, 0), (602, -errno, 0)]);
                assert!(
                    events.is_empty(),
                    "cancellation is not socket failure: {errno}"
                );
                assert_eq!(ended, vec![token], "exactly one re-arm for errno={errno}");
                assert_eq!(state.registrations[&token].active_poll_user_data, None);
                assert!(state.poll_ops.is_empty());
            }
        }

        #[test]
        fn test_oneshot_bookkeeping_rearms_only_active_external_cancellations() {
            for errno in [libc::ECANCELED, libc::ENOENT] {
                for interest in [Interest::READABLE, edge_interest() | Interest::ONESHOT] {
                    let token = Token::new(8_104);
                    let mut state = seeded_state(token, interest, 701);
                    state.poll_ops.insert(700, token); // Replaced operation.
                    state.poll_ops.insert(699, Token::new(8_105)); // Retired registration.
                    let (events, rearm) = apply_batch(
                        &mut state,
                        &[(700, -errno, 0), (699, -errno, 0), (998, -errno, 0)],
                    );
                    assert!(events.is_empty() && rearm.is_empty());
                    assert_eq!(state.registrations[&token].active_poll_user_data, Some(701));
                    assert_eq!(state.poll_ops.len(), 1);
                    assert_eq!(state.poll_ops.get(&701), Some(&token));

                    // F_MORE is not a terminal cancellation and cannot retire
                    // or replace an operation whose final CQE is still pending.
                    let (events, rearm) = apply_batch(&mut state, &[(701, -errno, CQE_F_MORE)]);
                    assert!(events.is_empty() && rearm.is_empty());
                    assert_eq!(state.registrations[&token].active_poll_user_data, Some(701));
                    assert_eq!(state.poll_ops.get(&701), Some(&token));

                    let (events, rearm) =
                        apply_batch(&mut state, &[(701, -errno, 0), (701, -errno, 0)]);
                    assert!(events.is_empty(), "cancellation is not readiness: {errno}");
                    assert_eq!(rearm, vec![token], "one replacement for {interest:?}/{errno}");
                    assert_eq!(state.registrations[&token].interest, interest);
                    assert_eq!(state.registrations[&token].active_poll_user_data, None);
                    assert!(state.poll_ops.is_empty());

                    // After a fresh arm, an old cancellation must not suppress
                    // normal readiness or keep the one-shot operation armed.
                    state.poll_ops.insert(702, token);
                    state.registrations.get_mut(&token).unwrap().active_poll_user_data = Some(702);
                    let (events, rearm) = apply_batch(
                        &mut state,
                        &[(701, -errno, 0), (702, i32::from(libc::POLLIN), 0)],
                    );
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0].token, token);
                    assert_eq!(events[0].ready, Interest::READABLE);
                    assert!(rearm.is_empty(), "successful one-shot readiness is final");
                    assert_eq!(state.registrations[&token].active_poll_user_data, None);
                    assert!(state.poll_ops.is_empty());

                    let mut retired = seeded_state(token, interest, 703);
                    assert_eq!(remove_registration_poll_ops(&mut retired, token), vec![703]);
                    assert!(retired.forget_registration(token).is_some());
                    let (events, rearm) = apply_batch(&mut retired, &[(703, -errno, 0)]);
                    assert!(events.is_empty() && rearm.is_empty());
                    assert!(retired.registrations.is_empty() && retired.poll_ops.is_empty());
                }
            }
        }

        fn assert_peer_eof_after_cleanup(reactor: &IoUringReactor, peer: &mut UnixStream) {
            peer.set_nonblocking(true).expect("nonblocking peer");
            let deadline = std::time::Instant::now() + EDGE_WAIT;
            let mut events = Events::with_capacity(16);
            let mut byte = [0_u8; 1];
            loop {
                match std::io::Read::read(peer, &mut byte) {
                    Ok(0) => return,
                    Ok(_) => panic!("unexpected payload while waiting for EOF"),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "a forgotten poll still holds the closed peer's file reference"
                        );
                        reactor
                            .poll(&mut events, Some(Duration::from_millis(20)))
                            .expect("drive retained cancellation");
                        assert!(
                            events.is_empty(),
                            "cleanup leaked user readiness: {events:?}"
                        );
                    }
                    Err(error) => panic!("expected EOF after cancellation, got {error}"),
                }
            }
        }

        /// br-asupersync-46kfli: the fault happens after both PollAdd and its
        /// cleanup are really in the SQ. Reuse the original descriptor before
        /// submitting either; cleanup must end the old poll without observing
        /// or closing the replacement socket.
        #[test]
        fn failed_poll_add_retains_ownership_across_fd_reuse() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (local, mut old_peer) = nonblocking_pair();
            let mut source = OwnedFd::from(local);
            let original_fd = source.as_raw_fd();
            let identity = fd_identity(original_fd).expect("original identity");
            let token = Token::new(8_201);
            submit_registered(&reactor);
            reactor.ring.lock().fail_submissions = true;

            reactor
                .register(&source, token, edge_interest())
                .expect("the polling thread submits this");
            // Inject the failure after PollAdd enters the SQ.
            assert_refused(&reactor, token);
            reactor.deregister(token).expect("give up the failed poll");
            assert_eq!(reactor.registration_count(), 0);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            {
                let mut ring = reactor.ring.lock();
                assert_eq!(ring.submission().len(), 2, "queued add and cancellation");
                let retained = ring.staged_poll_fd.as_ref().expect("SQ owns a duplicate");
                assert_ne!(retained.as_raw_fd(), original_fd);
                assert_eq!(fd_identity(retained.as_raw_fd()).unwrap(), identity);
                assert!(
                    ring.pending_poll_removes.is_empty(),
                    "remove already entered SQ"
                );
            }
            assert_eq!(fd_identity(original_fd).unwrap(), identity);
            nix::unistd::write(&source, b"x").expect("a failed poll must not close original");
            old_peer
                .set_read_timeout(Some(EDGE_WAIT))
                .expect("bounded read");
            let mut byte = [0_u8; 1];
            std::io::Read::read_exact(&mut old_peer, &mut byte).expect("original still works");
            assert_eq!(byte, *b"x");

            let (replacement, mut new_peer) = nonblocking_pair();
            nix::unistd::dup2(&replacement, &mut source).expect("reuse the exact original fd");
            drop(replacement);
            assert_eq!(source.as_raw_fd(), original_fd);
            assert_ne!(fd_identity(original_fd).unwrap(), identity);

            reactor.ring.lock().fail_submissions = false;
            reactor
                .register(&source, token, edge_interest())
                .expect("the failed registration did not reserve its token or fd");
            std::io::Write::write_all(&mut new_peer, b"y").expect("replacement write");
            let seen = readiness_for(&reactor, token, EDGE_WAIT, true);
            assert_eq!(seen.len(), 1, "only the replacement reports: {seen:?}");
            assert!(seen[0].is_readable() && !seen[0].is_error());
            assert_eq!(nix::unistd::read(&source, &mut byte).unwrap(), 1);
            assert_eq!(byte, *b"y");
            assert_peer_eof_after_cleanup(&reactor, &mut old_peer);
            assert!(reactor.ring.lock().staged_poll_fd.is_none());

            reactor.deregister(token).expect("release replacement");
            drop(source);
            assert_peer_eof_after_cleanup(&reactor, &mut new_peer);
            assert_eq!(reactor.registration_count(), 0);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
        }

        #[test]
        fn failed_poll_add_after_kernel_submission_retries_queued_cancellation() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (local, mut peer) = nonblocking_pair();
            let token = Token::new(8_205);
            submit_registered(&reactor);
            reactor.ring.lock().fail_after_next_submit = true;

            reactor
                .register(&local, token, edge_interest())
                .expect("the polling thread submits this");
            // Report the failure after the kernel actually consumed PollAdd.
            assert_refused(&reactor, token);
            reactor.deregister(token).expect("give up the failed poll");
            assert_eq!(reactor.registration_count(), 0);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            {
                let mut ring = reactor.ring.lock();
                assert!(
                    !ring.fail_after_next_submit,
                    "the real submit reached the hook"
                );
                assert!(ring.fail_submissions, "cleanup submission is still blocked");
                assert_eq!(
                    ring.submission().len(),
                    1,
                    "only cancellation remains queued"
                );
                assert!(
                    ring.staged_poll_fd.is_none(),
                    "the kernel consumed the duplicate"
                );
                assert!(
                    ring.pending_poll_removes.is_empty(),
                    "cancellation owns an SQE"
                );
            }

            drop(local);
            peer.set_nonblocking(true).expect("nonblocking peer");
            let mut byte = [0_u8; 1];
            let pending = std::io::Read::read(&mut peer, &mut byte)
                .expect_err("the live kernel poll still holds the closed socket");
            assert_eq!(pending.kind(), io::ErrorKind::WouldBlock);

            reactor.ring.lock().fail_submissions = false;
            assert_peer_eof_after_cleanup(&reactor, &mut peer);
            let mut ring = reactor.ring.lock();
            assert!(ring.submission().is_empty());
            assert!(ring.staged_poll_fd.is_none());
            assert!(ring.pending_poll_removes.is_empty());
        }

        #[test]
        fn failed_poll_replacement_reports_once_and_loses_no_readiness() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (local, mut peer) = nonblocking_pair();
            let token = Token::new(8_202);
            reactor
                .register(&local, token, edge_interest())
                .expect("register");
            let original = active_poll_user_data_for_token(&reactor, token).unwrap();
            submit_registered(&reactor);
            reactor.ring.lock().fail_submissions = true;

            reactor
                .modify(token, edge_interest())
                .expect("the polling thread submits the replacement");
            let failed = active_poll_user_data_for_token(&reactor, token).unwrap();
            assert_ne!(failed, original);
            assert_refused(&reactor, token);
            assert_eq!(reactor.registration_count(), 1);
            {
                let mut ring = reactor.ring.lock();
                assert_eq!(
                    ring.submission().len(),
                    3,
                    "the end of the original, the failed replacement and its cleanup"
                );
                assert!(ring.staged_poll_fd.is_some());
            }

            // This byte arrives while neither poll is armed.
            std::io::Write::write_all(&mut peer, b"x").expect("make the socket readable");
            reactor.ring.lock().fail_submissions = false;
            reactor
                .modify(token, edge_interest())
                .expect("the reason is reported only once");
            let seen = readiness_for(&reactor, token, EDGE_WAIT, true);
            assert_eq!(
                seen.len(),
                1,
                "failed replacement must not duplicate readiness"
            );
            assert!(seen[0].is_readable() && !seen[0].is_error());
            assert_eq!(drain_readable(&local), 1);
            let quiet = readiness_for(&reactor, token, EDGE_QUIET, false);
            assert!(quiet.is_empty(), "both ended polls stay silent: {quiet:?}");
            assert_eq!(tracked_poll_op_count(&reactor), 1);
            assert!(reactor.ring.lock().staged_poll_fd.is_none());

            reactor.deregister(token).expect("release the last poll");
            drop(local);
            assert_peer_eof_after_cleanup(&reactor, &mut peer);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
        }

        #[test]
        fn failed_automatic_poll_rearm_cancels_the_unmapped_submission() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (local, mut peer) = nonblocking_pair();
            let token = Token::new(8_203);
            reactor
                .register(&local, token, edge_interest())
                .expect("register");
            let original = active_poll_user_data_for_token(&reactor, token).unwrap();
            submit_registered(&reactor);
            reactor
                .submit_poll_remove(original, true)
                .expect("end the original poll");
            let (result, flags) = raw_cqe_for(&reactor, original, true).expect("terminal CQE");
            assert_eq!(result, -libc::ECANCELED);

            let mut emitted = SmallVec::new();
            let mut removes = SmallVec::new();
            let mut ended = SmallVec::new();
            {
                let mut state = reactor.state.lock();
                process_completion_batch_locked(
                    &mut state,
                    [(original, result, flags)],
                    &mut emitted,
                    &mut removes,
                    &mut ended,
                );
            }
            assert_eq!(active_poll_user_data_for_token(&reactor, token), None);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            emitted.clear();
            reactor.ring.lock().fail_submissions = true;
            {
                let mut state = reactor.state.lock();
                reactor.rearm_poll_locked(&mut state, token, &mut emitted, &mut removes);
            }
            assert!(emitted.is_empty(), "the next poll cycle submits it");
            assert_refused(&reactor, token);
            assert_eq!(tracked_poll_op_count(&reactor), 0);
            {
                let mut ring = reactor.ring.lock();
                assert_eq!(
                    ring.submission().len(),
                    2,
                    "rearm and cleanup queued after fault"
                );
                assert!(ring.staged_poll_fd.is_some());
            }

            reactor.ring.lock().fail_submissions = false;
            reactor
                .modify(token, edge_interest())
                .expect("recover disarmed registration");
            std::io::Write::write_all(&mut peer, b"x").expect("readiness after recovery");
            let seen = readiness_for(&reactor, token, EDGE_WAIT, true);
            assert_eq!(seen.len(), 1);
            assert!(seen[0].is_readable() && !seen[0].is_error());
            assert_eq!(drain_readable(&local), 1);
            reactor.deregister(token).expect("release recovered poll");
            drop(local);
            assert_peer_eof_after_cleanup(&reactor, &mut peer);
            assert!(reactor.ring.lock().staged_poll_fd.is_none());
            assert_eq!(tracked_poll_op_count(&reactor), 0);
        }

        #[test]
        fn failed_poll_removal_is_retried_before_and_after_its_sq_push() {
            for full_queue in [false, true] {
                let Some(reactor) = edge_reactor_or_skip() else {
                    return;
                };
                let (local, mut peer) = nonblocking_pair();
                let token = Token::new(8_204);
                reactor
                    .register(&local, token, edge_interest())
                    .expect("register");
                submit_registered(&reactor);
                {
                    let mut ring = reactor.ring.lock();
                    if full_queue {
                        fill_submission_queue(&mut ring);
                    }
                    ring.fail_submissions = true;
                }

                reactor
                    .deregister(token)
                    .expect("release token while retaining cleanup");
                assert_eq!(reactor.registration_count(), 0);
                assert_eq!(tracked_poll_op_count(&reactor), 0);
                {
                    let mut ring = reactor.ring.lock();
                    if full_queue {
                        assert!(ring.submission().is_full());
                        assert_eq!(ring.pending_poll_removes.len(), 1, "remove not yet in SQ");
                    } else {
                        assert_eq!(ring.submission().len(), 1, "remove already owns an SQE");
                        assert!(ring.pending_poll_removes.is_empty());
                    }
                    ring.fail_submissions = false;
                }

                drop(local);
                assert_peer_eof_after_cleanup(&reactor, &mut peer);
                let ring = reactor.ring.lock();
                assert!(ring.pending_poll_removes.is_empty());
                assert!(ring.staged_poll_fd.is_none());
            }
        }

        #[test]
        fn queued_wake_rearm_is_not_duplicated_after_submit_failure() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            submit_registered(&reactor);
            reactor.wake().expect("complete the initial wake poll");
            let (result, flags) = raw_cqe_for(&reactor, WAKE_USER_DATA, true).expect("wake CQE");
            assert!(result >= 0 && !cqueue::more(flags));
            reactor.wake_pending.store(false, Ordering::Release);
            reactor.drain_wake_fd();
            {
                let mut ring = reactor.ring.lock();
                ring.fail_submissions = true;
                reactor
                    .rearm_wake_poll(&mut ring)
                    .expect("SQ owns the queued wake poll");
                assert_eq!(ring.submission().len(), 1);
                ring.fail_submissions = false;
            }
            reactor.wake().expect("wake after failed submission");
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(EDGE_WAIT))
                .expect("submit and consume wake");
            assert!(events.is_empty());
            assert!(!reactor.wake_rearm_needed.load(Ordering::Acquire));
            assert!(!reactor.wake_pending.load(Ordering::Acquire));
        }

        /// br-asupersync-n89rul H1: a kernel without IORING_FEAT_EXT_ARG
        /// (before 5.11) answers every timed wait with EINVAL, so the
        /// constructor refuses such a ring with `Unsupported`, which makes
        /// `create_reactor` fall back to epoll. A kernel with it is accepted,
        /// and a reactor built here then completes a timed poll.
        #[test]
        fn a_ring_without_ext_arg_is_refused_and_a_timed_poll_works_with_it() {
            let refused = ext_arg_supported(false).expect_err("no EXT_ARG must be refused");
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
            ext_arg_supported(true).expect("EXT_ARG is accepted");

            let Some(reactor) = new_or_skip() else {
                return;
            };
            assert!(
                reactor.ring.lock().params().is_feature_ext_arg(),
                "a constructed reactor's ring supports EXT_ARG"
            );
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::from_millis(5)))
                .expect("a timed poll on an idle reactor returns once the timeout passes");
        }
    }

    // asupersync-ubwvb0: persistent edge-triggered registrations, and the test
    // and benchmark hooks. These items follow the test module so that every
    // line locator in artifacts/unsafe_boundary_ledger_v1.json for this file
    // keeps its line.

    /// Whether `interest` is served by one multishot poll: `EDGE_TRIGGERED`
    /// without `ONESHOT`, the counterpart of epoll's persistent `EPOLLET`.
    /// `EDGE_TRIGGERED | ONESHOT` stays a single-shot poll that `modify`
    /// re-arms, like `EPOLLET | EPOLLONESHOT`.
    #[inline]
    fn is_multishot(interest: Interest) -> bool {
        interest.is_edge_triggered() && !interest.is_oneshot()
    }

    /// Whether `modify` to `interest` can leave the in-flight poll as it is:
    /// it is armed, single-shot and already watches `interest`. A multishot
    /// poll is replaced even then, so that readiness already present is
    /// reported again, as epoll's `EPOLL_CTL_MOD` does for `EPOLLET`.
    fn modify_keeps_armed_poll(info: &RegistrationInfo, interest: Interest) -> bool {
        info.active_poll_user_data.is_some() && interest == info.interest && !is_multishot(interest)
    }

    fn remove_registration_poll_ops(state: &mut ReactorState, token: Token) -> Vec<u64> {
        let mut removed = Vec::new();
        state.poll_ops.retain(|poll_user_data, mapped_token| {
            if *mapped_token == token {
                removed.push(*poll_user_data);
                false
            } else {
                true
            }
        });
        removed
    }

    fn push_error_to_io(_err: io_uring::squeue::PushError) -> io::Error {
        io::Error::new(io::ErrorKind::WouldBlock, "submission queue full")
    }

    impl ReactorState {
        /// The token a poll completion belongs to. A completion that carries
        /// `IORING_CQE_F_MORE` leaves its multishot poll's user_data mapped,
        /// and so reserved against reuse, for the completions still to come;
        /// any other completion is the request's last and unmaps it.
        fn poll_op_token(&mut self, user_data: u64, more: bool) -> Option<Token> {
            if more {
                self.poll_ops.get(&user_data).copied()
            } else {
                self.poll_ops.remove(&user_data)
            }
        }

        /// Keeps the errors of polls that could not be submitted for `modify`.
        /// A descriptor that is gone needs none: its registration is dropped.
        fn note_refused_polls(&mut self, refused: &[(u64, i32)]) {
            for &(user_data, errno) in refused {
                if let Some(token) = self.poll_ops.get(&user_data)
                    && let Some(info) = self.registrations.get_mut(token)
                    && info.active_poll_user_data == Some(user_data)
                    && !is_terminal_fd_errno(errno)
                {
                    info.refusal = Some(errno);
                }
            }
        }
    }

    /// Probes whether the kernel keeps a poll request armed across completions
    /// (`IORING_POLL_ADD_MULTI`, Linux 5.13+), which persistent `EDGE_TRIGGERED`
    /// registrations need.
    ///
    /// A multishot poll armed on an idle socket must report the byte written
    /// after it with a completion that carries `IORING_CQE_F_MORE`; the
    /// AsyncCancel the reactor uses for multishot polls must then end it with
    /// a last `-ECANCELED` completion, which the probe consumes before it
    /// reports support. A kernel that predates the flag fails the poll with
    /// `EINVAL`, classified as unsupported. The stream pair is declared before
    /// the temporary ring, so on every early return the ring, with any poll
    /// still in flight, is torn down before the descriptors close.
    fn probe_multishot_poll_operation() -> IoUringProbeOutcome {
        const POLL_USER_DATA: u64 = 21;
        const CANCEL_USER_DATA: u64 = 22;

        let (local, mut peer) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => return classify_probe_error(&error),
        };
        let mut ring = match IoUring::new(4) {
            Ok(ring) => ring,
            Err(error) => return classify_probe_error(&error),
        };
        let mask = interest_to_poll_mask(Interest::READABLE | Interest::EDGE_TRIGGERED);
        let poll_entry = opcode::PollAdd::new(types::Fd(local.as_raw_fd()), mask)
            .multi(true)
            .build()
            .user_data(POLL_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &poll_entry) {
            return outcome;
        }
        if let Err(error) = ring.submit() {
            return classify_probe_error(&error);
        }
        // The byte arrives after the poll is armed, so its wakeup produces the
        // completion whether or not a kernel reports readiness found at arming.
        if let Err(error) = peer.write_all(&[1]) {
            return classify_probe_error(&error);
        }
        let (user_data, result, flags) = match wait_probe_completion(&mut ring) {
            Ok(completion) => completion,
            Err(outcome) => return outcome,
        };
        if user_data != POLL_USER_DATA {
            return IoUringProbeOutcome::Error;
        }
        if let Some(errno) = completion_errno(result) {
            return classify_probe_error(&io::Error::from_raw_os_error(errno));
        }
        if !cqueue::more(flags) || !poll_mask_to_interest(result as u32).is_readable() {
            return IoUringProbeOutcome::Error;
        }

        let cancel_entry = opcode::AsyncCancel::new(POLL_USER_DATA)
            .build()
            .user_data(CANCEL_USER_DATA);
        if let Err(outcome) = push_probe_entry(&mut ring, &cancel_entry) {
            return outcome;
        }
        let mut cancel_seen = false;
        let mut last_seen = false;
        // The cancel's completion and the poll's last one, with room for one
        // more readiness completion that may precede the cancellation.
        for _ in 0..3 {
            let (user_data, result, flags) = match wait_probe_completion(&mut ring) {
                Ok(completion) => completion,
                Err(outcome) => return outcome,
            };
            match user_data {
                CANCEL_USER_DATA if result == 0 => cancel_seen = true,
                POLL_USER_DATA if result == -libc::ECANCELED && !cqueue::more(flags) => {
                    last_seen = true;
                }
                POLL_USER_DATA if result >= 0 && cqueue::more(flags) => {}
                _ => return IoUringProbeOutcome::Error,
            }
            if cancel_seen && last_seen {
                return IoUringProbeOutcome::Supported;
            }
        }
        IoUringProbeOutcome::Error
    }

    impl IoUringReactor {
        /// Seeds synthetic poll-registration state for test/benchmark harnesses.
        #[cfg(any(test, feature = "test-internals"))]
        #[doc(hidden)]
        pub fn bench_seed_registration(
            &self,
            token: Token,
            interest: Interest,
            active_poll_user_data: u64,
        ) {
            let mut state = self.state.lock();
            state.poll_ops.insert(active_poll_user_data, token);
            state.registrations.insert(
                token,
                RegistrationInfo {
                    raw_fd: self.wake_fd.as_raw_fd(),
                    interest,
                    active_poll_user_data: Some(active_poll_user_data),
                    fd_identity: FdIdentity::synthetic(),
                    refusal: None,
                },
            );
        }

        /// Runs the batched CQE bookkeeping path against synthetic completions.
        /// Each `(user_data, result)` pair is a last completion: its CQE flags
        /// carry no `IORING_CQE_F_MORE`.
        #[cfg(any(test, feature = "test-internals"))]
        #[doc(hidden)]
        #[must_use]
        pub fn bench_process_completion_batch(
            &self,
            completions: &[(u64, i32)],
            events: &mut Events,
        ) -> usize {
            events.clear();
            let mut emitted_events = SmallVec::<[Event; 64]>::new();
            let mut deferred_poll_removes = SmallVec::<[u64; 16]>::new();
            {
                let mut state = self.state.lock();
                self.complete_poll_batch_locked(
                    &mut state,
                    completions
                        .iter()
                        .map(|&(user_data, res)| (user_data, res, 0)),
                    &mut emitted_events,
                    &mut deferred_poll_removes,
                );
            }
            for poll_user_data in deferred_poll_removes {
                let _ = self.submit_poll_remove(poll_user_data, false);
            }
            for event in emitted_events {
                events.push(event);
            }
            events.len()
        }

        /// Applies one batch of poll completions under the state lock, then
        /// re-arms persistent edge polls ended with readiness and any active
        /// poll ended by external cancellation. The re-arm holds
        /// the same state lock, as `register` and `modify` do, so a concurrent
        /// `deregister` either runs first and leaves nothing to re-arm, or runs
        /// after and cancels the new poll.
        fn complete_poll_batch_locked(
            &self,
            state: &mut ReactorState,
            completions: impl IntoIterator<Item = (u64, i32, u32)>,
            emitted_events: &mut SmallVec<[Event; 64]>,
            deferred_poll_removes: &mut SmallVec<[u64; 16]>,
        ) {
            let mut polls_to_rearm = SmallVec::<[Token; 4]>::new();
            process_completion_batch_locked(
                state,
                completions,
                emitted_events,
                deferred_poll_removes,
                &mut polls_to_rearm,
            );
            for token in polls_to_rearm {
                self.rearm_poll_locked(state, token, emitted_events, deferred_poll_removes);
            }
        }

        /// Arms a fresh poll with the registration's original interest after
        /// external cancellation, or a persistent edge poll that ended without
        /// `IORING_CQE_F_MORE` (asupersync-46kfli, asupersync-ubwvb0).
        ///
        /// Like `modify`, it first compares the descriptor with the identity
        /// captured at registration: a closed or reused descriptor number drops
        /// the registration with an ERROR event instead of arming a poll on
        /// another file. A failed submission reports ERROR and leaves the
        /// registration disarmed until `modify` re-arms it.
        fn rearm_poll_locked(
            &self,
            state: &mut ReactorState,
            token: Token,
            emitted_events: &mut SmallVec<[Event; 64]>,
            deferred_poll_removes: &mut SmallVec<[u64; 16]>,
        ) {
            let Some(info) = state.registrations.get(&token).copied() else {
                return;
            };
            if info.active_poll_user_data.is_some() {
                return;
            }
            if !fd_identity(info.raw_fd).is_ok_and(|identity| identity == info.fd_identity) {
                emitted_events.push(Event::errored(token));
                deferred_poll_removes.extend(remove_registration_poll_ops(state, token));
                state.forget_registration(token);
                return;
            }
            let armed = state.allocate_poll_user_data().and_then(|user_data| {
                self.request_poll(info.raw_fd, info.interest, user_data, info.fd_identity)
                    .map(|()| user_data)
            });
            match armed {
                Ok(user_data) => {
                    state.poll_ops.insert(user_data, token);
                    if let Some(info) = state.registrations.get_mut(&token) {
                        info.active_poll_user_data = Some(user_data);
                    }
                }
                Err(_) => emitted_events.push(Event::errored(token)),
            }
        }
    }

    /// Owns work accepted by the SQ independently of registration bookkeeping
    /// (br-asupersync-46kfli). An io_uring_enter error does not retract an SQE.
    ///
    /// The ring is declared first so teardown cancels queued and in-flight work
    /// before the staged descriptor closes. This reactor never enables SQPOLL:
    /// after a submit syscall returns and the SQ is empty, the kernel has taken
    /// every file reference and the private duplicate can safely be released.
    struct RingState {
        ring: IoUring,
        staged_poll_fd: Option<OwnedFd>,
        pending_poll_removes: VecDeque<(u64, bool)>,
        /// The ring's count of dropped completions when it was last read.
        seen_dropped: u32,
        #[cfg(test)]
        fail_submissions: bool,
        #[cfg(test)]
        fail_after_next_submit: bool,
    }

    impl RingState {
        fn new(ring: IoUring) -> Self {
            Self {
                ring,
                staged_poll_fd: None,
                pending_poll_removes: VecDeque::new(),
                seen_dropped: 0,
                #[cfg(test)]
                fail_submissions: false,
                #[cfg(test)]
                fail_after_next_submit: false,
            }
        }

        fn release_consumed_poll_fd(&mut self) {
            if self.ring.submission().is_empty() {
                self.staged_poll_fd = None;
            }
        }

        fn submit(&mut self) -> io::Result<usize> {
            #[cfg(test)]
            if self.fail_submissions {
                // Callers have already pushed their SQEs. Unlike a push fault,
                // this leaves entries the next syscall can still consume.
                return Err(io::Error::from_raw_os_error(libc::ENOMEM));
            }
            let result = self.ring.submit();
            self.release_consumed_poll_fd();
            #[cfg(test)]
            if self.fail_after_next_submit && result.as_ref().is_ok_and(|&submitted| submitted > 0)
            {
                // Model an uncertain submit outcome after real kernel progress,
                // then keep the subsequent cleanup SQE queued for a later poll.
                self.fail_after_next_submit = false;
                self.fail_submissions = true;
                return Err(io::Error::from_raw_os_error(libc::ENOMEM));
            }
            result
        }

        /// Waits for a completion. `wait_outcome` has the errors that are none.
        fn wait(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            #[cfg(test)]
            if self.fail_submissions {
                return Err(io::Error::from_raw_os_error(libc::ENOMEM));
            }
            let result = match timeout {
                None => self.ring.submitter().submit_and_wait(1),
                Some(Duration::ZERO) => self.ring.submitter().submit(),
                Some(duration) => {
                    let ts = types::Timespec::new()
                        .sec(duration.as_secs())
                        .nsec(duration.subsec_nanos());
                    let args = types::SubmitArgs::new().timespec(&ts);
                    self.ring.submitter().submit_with_args(1, &args)
                }
            };
            self.release_consumed_poll_fd();
            wait_outcome(result)
        }

        fn finish_staged_poll_submission(&mut self) -> io::Result<()> {
            if self.staged_poll_fd.is_some() {
                self.submit()?;
                if self.staged_poll_fd.is_some() {
                    // Keep descriptor retention bounded even if submit makes
                    // only partial progress. A later poll retries this queue.
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "previous io_uring poll submission is still queued",
                    ));
                }
            }
            Ok(())
        }

        /// Submits one poll. Only the thread that runs `poll` calls this.
        fn submit_poll_add(&mut self, user_data: u64, request: &PollRequest) -> io::Result<()> {
            self.flush_pending_poll_removes()?;
            self.finish_staged_poll_submission()?;
            let descriptor = duplicate_poll_fd(request.raw_fd, request.fd_identity)?;
            let raw_fd = descriptor.as_raw_fd();
            if let Err(err) = submit_poll_entry(self, raw_fd, request.interest, user_data) {
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                self.submit()?;
                submit_poll_entry(self, raw_fd, request.interest, user_data)?;
            }
            // The SQ owns the entry from this point, even if io_uring_enter
            // fails. Keep its descriptor alive until the kernel consumes it;
            // the owner may close or reuse request.raw_fd at any time.
            self.staged_poll_fd = Some(descriptor);
            match self.submit() {
                Ok(_) => Ok(()),
                Err(error) => {
                    // The registration will not keep this failed poll. Retain
                    // its cancellation even if the cleanup submission also
                    // fails; poll retries anything not yet queued.
                    self.queue_poll_remove(user_data, is_multishot(request.interest));
                    let _ = self.flush_pending_poll_removes();
                    Err(error)
                }
            }
        }

        fn queue_poll_remove(&mut self, user_data: u64, multishot: bool) {
            for pending in &mut self.pending_poll_removes {
                if pending.0 == user_data {
                    // A later best-effort one-shot remove cannot downgrade an
                    // already retained multishot cancellation.
                    pending.1 |= multishot;
                    return;
                }
            }
            self.pending_poll_removes.push_back((user_data, multishot));
        }

        fn flush_pending_poll_removes(&mut self) -> io::Result<()> {
            if self.pending_poll_removes.is_empty() {
                return Ok(());
            }
            while let Some(&(user_data, multishot)) = self.pending_poll_removes.front() {
                if let Err(error) = push_poll_remove_entry(&mut self.ring, user_data, multishot) {
                    if error.kind() != io::ErrorKind::WouldBlock {
                        return Err(error);
                    }
                    self.submit()?;
                    push_poll_remove_entry(&mut self.ring, user_data, multishot)?;
                }
                // Only an actual SQ push transfers ownership of this removal
                // to the ring. A failed later submit leaves that SQE queued.
                // Our PollAdds have no ASYNC/LINK/DRAIN flags: the kernel
                // installs a live poll in its cancellation hash (or completes
                // it) before issuing this later SQE, even in the same batch.
                // AsyncCancel can therefore find every live multishot target;
                // ENOENT means that target already ended, not a future add.
                self.pending_poll_removes.pop_front();
            }
            self.submit().map(|_| ())
        }
    }

    impl std::ops::Deref for RingState {
        type Target = IoUring;

        fn deref(&self) -> &Self::Target {
            &self.ring
        }
    }

    impl std::ops::DerefMut for RingState {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.ring
        }
    }

    /// Retains the file named by an SQE even after its caller sees a submit
    /// failure and closes or reuses the original descriptor number.
    fn duplicate_poll_fd(raw_fd: RawFd, expected_identity: FdIdentity) -> io::Result<OwnedFd> {
        // SAFETY: F_DUPFD_CLOEXEC accepts an arbitrary descriptor number and
        // reports EBADF for an invalid one; it never closes the caller's fd.
        // A nonnegative result is a new descriptor owned only by this helper,
        // immediately wrapped for exactly one close on every subsequent path.
        let descriptor = unsafe {
            let duplicated = libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0);
            if duplicated < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(duplicated)
        };
        if fd_identity(descriptor.as_raw_fd())? != expected_identity {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        Ok(descriptor)
    }

    // br-asupersync-n89rul H1. Like the items above, this follows the test
    // module so that the file's unsafe-ledger line locators keep their lines.

    /// Refuses a ring whose kernel cannot take a timeout in `io_uring_enter`.
    ///
    /// The reactor's timed `poll` goes through `submit_with_args`, which sets
    /// `IORING_ENTER_EXT_ARG`. Kernels before 5.11 lack that flag and answer
    /// every timed wait with `EINVAL`, so an idle runtime blocked on accept or
    /// read would never see readiness. With the ring refused, `create_reactor`
    /// falls back to epoll.
    fn require_ext_arg(ring: IoUring) -> io::Result<IoUring> {
        ext_arg_supported(ring.params().is_feature_ext_arg())?;
        Ok(ring)
    }

    fn ext_arg_supported(supported: bool) -> io::Result<()> {
        if supported {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "io_uring without IORING_FEAT_EXT_ARG (Linux before 5.11) cannot bound a wait; \
                 use the epoll reactor",
            ))
        }
    }

    impl IoUringReactor {
        /// Submits what `request_poll` has left here, with the ring held, and
        /// returns the polls that failed as `(user_data, errno)`. An error
        /// without a number means that the queue is still full.
        fn submit_requested_polls(&self, ring: &mut RingState) -> SmallVec<[(u64, i32); 4]> {
            let requests = std::mem::take(&mut *self.poll_requests.lock());
            let mut refused = SmallVec::new();
            for (user_data, request) in requests {
                if let Err(error) = ring.submit_poll_add(user_data, &request) {
                    refused.push((user_data, error.raw_os_error().unwrap_or(libc::EAGAIN)));
                }
            }
            refused
        }

        /// Interrupts a blocking poll before waiting for its ring lock.
        ///
        /// Direct backend callers need the same progress guarantee as callers
        /// through `IoDriver`: `poll(None)` retains this mutex while waiting in
        /// the kernel. One wake is insufficient if a competing poller consumes
        /// it and starts another wait before the mutator acquires the mutex.
        /// Repeat the wake until the ring is acquired, leaving the uncontended
        /// path free of eventfd writes.
        ///
        /// `wake` only writes our eventfd; it invokes no user callback while a
        /// caller holds registration or buffer-pool state. The poller releases
        /// the ring before acquiring registration state, preserving lock order.
        fn lock_ring_for_mutation(&self) -> crate::sync::pl::MutexGuard<'_, RingState> {
            if let Some(guard) = self.ring.try_lock() {
                return guard;
            }
            loop {
                let _ = self.wake();
                if let Some(guard) = self.ring.try_lock_for(Duration::from_millis(1)) {
                    return guard;
                }
            }
        }
    }

    // br-asupersync-46kfli: a completion that the kernel dropped. A kernel that
    // has no room in the completion queue keeps the completion aside, and drops
    // it only when it has no memory for that either. The ring then counts the
    // loss, but nothing says whose completion it was.

    /// Turns the result of a wait into a failure of the ring, or none. A timed
    /// wait that expires is none. Neither is `EBADR`, with which the next wait
    /// reports a dropped completion once (Linux 5.19+): `take_completions` sees
    /// the same loss in the ring's counter, on every kernel.
    fn wait_outcome(result: io::Result<usize>) -> io::Result<()> {
        match result {
            Err(error) if !matches!(error.raw_os_error(), Some(libc::ETIME | libc::EBADR)) => {
                Err(error)
            }
            _ => Ok(()),
        }
    }

    impl RingState {
        /// Takes the completions `(user_data, result, CQE flags)` out of the
        /// ring, and says whether the kernel has dropped one since the last call.
        ///
        /// Completions of cancellations are left out: nobody waits for them. So
        /// is a second completion of the wake poll. After a loss there can be two
        /// wake polls, which complete together, and the caller arms one again for
        /// each completion that it gets.
        fn take_completions(&mut self) -> (SmallVec<[(u64, i32, u32); 64]>, bool) {
            let mut completions = SmallVec::new();
            let mut woken = false;
            let mut queue = self.ring.completion();
            for cqe in queue.by_ref() {
                let user_data = cqe.user_data();
                let repeated_wake =
                    user_data == WAKE_USER_DATA && std::mem::replace(&mut woken, true);
                if user_data != REMOVE_USER_DATA && !repeated_wake {
                    completions.push((user_data, cqe.result(), cqe.flags()));
                }
            }
            let dropped = queue.overflow();
            let lost = std::mem::replace(&mut self.seen_dropped, dropped) != dropped;
            (completions, lost)
        }
    }

    impl IoUringReactor {
        /// Arms every armed poll anew, after the kernel dropped a completion.
        ///
        /// The poll whose completion is lost may have ended with it, while its
        /// registration still counts as armed: its task would wait forever. A
        /// fresh poll reports the readiness that it finds, so no replaced poll
        /// takes an event with it, and an edge-triggered source may at worst be
        /// reported once more than necessary.
        fn replace_armed_polls_locked(
            &self,
            state: &mut ReactorState,
            emitted_events: &mut SmallVec<[Event; 64]>,
        ) {
            let armed: Vec<(Token, u64, bool)> = state
                .registrations
                .iter_mut()
                .filter_map(|(&token, info)| {
                    let user_data = info.active_poll_user_data.take()?;
                    Some((token, user_data, is_multishot(info.interest)))
                })
                .collect();
            let mut ended_polls = SmallVec::<[u64; 16]>::new();
            for (token, user_data, multishot) in armed {
                state.poll_ops.remove(&user_data);
                self.rearm_poll_locked(state, token, emitted_events, &mut ended_polls);
                let _ = self.submit_poll_remove(user_data, multishot);
            }
            for user_data in ended_polls {
                let _ = self.submit_poll_remove(user_data, false);
            }
        }
    }

    /// Says on stderr that a test of the live kernel did not run, and fails it
    /// under `ASUPERSYNC_REQUIRE_IO_URING=1`, like the skips of
    /// `tests/conformance_io_uring_buffer_pool.rs`.
    #[cfg(test)]
    fn skip(reason: std::fmt::Arguments<'_>) {
        assert!(
            !std::env::var("ASUPERSYNC_REQUIRE_IO_URING").is_ok_and(|value| value == "1"),
            "ASUPERSYNC_REQUIRE_IO_URING=1, but {reason}"
        );
        eprintln!("skipping io_uring test: {reason}");
    }

    #[cfg(test)]
    mod dropped_completion_tests {
        use super::tests::{
            EDGE_QUIET, EDGE_WAIT, drain_readable, edge_interest, edge_reactor_or_skip,
            new_or_skip, nonblocking_pair, readable_seen, readiness_for, submit_registered,
            tracked_poll_op_count,
        };
        use super::*;
        use std::io::Read;
        use std::time::Instant;

        /// The user_data of the poll that the reactor takes for armed.
        fn armed(reactor: &IoUringReactor, key: Token) -> u64 {
            reactor.state.lock().registrations[&key]
                .active_poll_user_data
                .expect("the registration should count as armed")
        }

        /// Lets the kernel post what is due and returns the number of
        /// completions that wait in the ring. Takes none of them.
        fn posted(reactor: &IoUringReactor) -> usize {
            let mut ring = reactor.ring.lock();
            ring.wait(Some(Duration::ZERO)).expect("enter the kernel");
            ring.completion().len()
        }

        fn wait_for_posted(reactor: &IoUringReactor, count: usize) {
            let deadline = Instant::now() + EDGE_WAIT;
            while posted(reactor) < count {
                assert!(
                    Instant::now() < deadline,
                    "the kernel never posted {count} completions"
                );
                std::thread::yield_now();
            }
        }

        /// Loses the completions that wait in the ring as a kernel without
        /// memory does: nobody gets them, and the ring's counter is ahead of
        /// what the reactor saw last. Returns their user_data, sorted.
        fn lose_posted(reactor: &IoUringReactor) -> Vec<u64> {
            let mut ring = reactor.ring.lock();
            let mut lost: Vec<u64> = ring.completion().map(|cqe| cqe.user_data()).collect();
            let count = u32::try_from(lost.len()).expect("few completions");
            ring.seen_dropped = ring.seen_dropped.wrapping_sub(count);
            lost.sort_unstable();
            lost
        }

        #[test]
        fn tasks_whose_completion_the_kernel_dropped_are_woken_all_the_same() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (once, mut once_peer) = nonblocking_pair();
            let (edge, mut edge_peer) = nonblocking_pair();
            let (idle, mut idle_peer) = nonblocking_pair();
            let [once_key, edge_key, idle_key] = [9_001, 9_002, 9_003].map(Token::new);
            for (source, key, interest) in [
                (&once, once_key, Interest::READABLE),
                (&edge, edge_key, edge_interest()),
                (&idle, idle_key, Interest::READABLE),
            ] {
                reactor.register(source, key, interest).expect("register");
            }
            submit_registered(&reactor);
            let [once_poll, edge_poll, idle_poll] =
                [once_key, edge_key, idle_key].map(|key| armed(&reactor, key));

            once_peer.write_all(b"x").expect("make the first ready");
            edge_peer.write_all(b"x").expect("make the second ready");
            reactor.wake().expect("wake the reactor");
            wait_for_posted(&reactor, 3);
            assert_eq!(
                lose_posted(&reactor),
                [once_poll, edge_poll, WAKE_USER_DATA],
                "both polls and the wake poll lose their completion"
            );
            assert_eq!(
                armed(&reactor, once_key),
                once_poll,
                "the reactor knows nothing yet"
            );

            let deadline = Instant::now() + EDGE_WAIT;
            let mut events = Events::with_capacity(8);
            let mut ready = Vec::new();
            while !(ready.contains(&once_key) && ready.contains(&edge_key)) {
                assert!(
                    Instant::now() < deadline,
                    "a task waits forever for a dropped completion; ready: {ready:?}"
                );
                reactor
                    .poll(&mut events, Some(Duration::from_millis(20)))
                    .expect("a dropped completion is not an error of the reactor");
                for event in &events {
                    assert!(event.ready.is_readable() && !event.is_error(), "{event:?}");
                    ready.push(event.token);
                }
            }
            assert!(!ready.contains(&idle_key), "nothing was ready there");

            // The wake poll lost its completion too, and is armed again.
            readiness_for(&reactor, idle_key, EDGE_QUIET, false);
            assert!(!reactor.wake_pending.load(Ordering::Acquire));
            reactor.wake().expect("wake the reactor again");
            wait_for_posted(&reactor, 1);

            // The poll that lost nothing was replaced, and reports once.
            assert_ne!(armed(&reactor, idle_key), idle_poll);
            assert_ne!(armed(&reactor, edge_key), edge_poll);
            idle_peer.write_all(b"x").expect("make the third ready");
            let delivered = readiness_for(&reactor, idle_key, EDGE_QUIET, false);
            assert!(
                delivered.len() == 1 && readable_seen(&delivered),
                "{delivered:?}"
            );
            assert_eq!(tracked_poll_op_count(&reactor), 1, "only the edge poll");

            // No replaced poll keeps the file of its source open. With a byte left
            // unread, the peer would read ECONNRESET and not the end.
            for source in [&once, &edge, &idle] {
                assert_eq!(drain_readable(source), 1);
            }
            for key in [once_key, edge_key, idle_key] {
                reactor.deregister(key).expect("deregister");
            }
            drop((once, edge, idle));
            for mut peer in [once_peer, edge_peer, idle_peer] {
                peer.set_read_timeout(Some(EDGE_WAIT))
                    .expect("bound the read");
                let end = peer.read(&mut [0]);
                assert!(matches!(end, Ok(0)), "a poll holds the socket: {end:?}");
            }
        }

        #[test]
        fn of_two_wake_polls_that_complete_together_one_is_armed_again() {
            let Some(reactor) = new_or_skip() else {
                return;
            };
            submit_registered(&reactor);
            reactor
                .rearm_wake_poll(&mut reactor.ring.lock())
                .expect("arm a second wake poll");

            reactor.wake().expect("wake both");
            wait_for_posted(&reactor, 2);
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(EDGE_WAIT))
                .expect("take both completions");
            assert!(events.is_empty(), "{events:?}");

            reactor.wake().expect("wake the one that is left");
            wait_for_posted(&reactor, 1);
            std::thread::sleep(EDGE_QUIET);
            assert_eq!(posted(&reactor), 1);
        }

        /// The kernel, not the test, ends or keeps the poll here. Without room
        /// for a completion with `IORING_CQE_F_MORE` it ends a multishot poll, or
        /// keeps the completion aside, depending on its version.
        #[test]
        fn an_edge_poll_goes_on_after_the_completion_queue_was_full() {
            let Some(reactor) = edge_reactor_or_skip() else {
                return;
            };
            let (left, mut right) = nonblocking_pair();
            let key = Token::new(9_004);
            reactor
                .register(&left, key, edge_interest())
                .expect("register");
            submit_registered(&reactor);
            let first = armed(&reactor, key);

            // This thread submitted the poll, so the kernel posts the completion
            // of each edge before the write that makes it returns.
            let capacity = reactor.ring.lock().completion().capacity();
            for _ in 0..2 * capacity {
                right.write_all(b"x").expect("make an edge");
                assert_eq!(drain_readable(&left), 1);
            }
            assert!(
                reactor.ring.lock().completion().is_full(),
                "{} edges left room in the completion queue",
                2 * capacity
            );

            let backlog = readiness_for(&reactor, key, EDGE_QUIET, false);
            assert!(readable_seen(&backlog));
            assert!(backlog.iter().all(|ready| !ready.is_error()));
            let now = armed(&reactor, key);
            eprintln!(
                "io_uring_full_completion_queue edges={} delivered={} ended_by_the_kernel={}",
                2 * capacity,
                backlog.len(),
                now != first
            );
            for _ in 0..2 {
                right.write_all(b"y").expect("make a later edge");
                let edge = readiness_for(&reactor, key, EDGE_WAIT, true);
                assert!(readable_seen(&edge), "a later edge is lost: {edge:?}");
                assert_eq!(drain_readable(&left), 1);
            }
            reactor.deregister(key).expect("deregister");
        }

        #[test]
        fn an_expired_wait_and_a_dropped_completion_are_no_failures_of_the_ring() {
            for errno in [libc::ETIME, libc::EBADR] {
                wait_outcome(Err(io::Error::from_raw_os_error(errno))).expect("no failure");
            }
            wait_outcome(Ok(3)).expect("three entries submitted");
            for errno in [libc::EINTR, libc::EBUSY, libc::ENOMEM, libc::EBADF] {
                let error = wait_outcome(Err(io::Error::from_raw_os_error(errno)))
                    .expect_err("the caller has to know");
                assert_eq!(error.raw_os_error(), Some(errno));
            }
        }
    }

    #[cfg(test)]
    mod mutation_tests {
        use super::*;
        use std::sync::mpsc;
        use std::time::Instant;

        const WATCHDOG: Duration = Duration::from_secs(10);

        /// Starts the mutation only after the otherwise idle poller owns the
        /// ring. An external wake is reserved for failure cleanup, so it cannot
        /// make the pre-fix implementation pass by releasing the blocked poll.
        fn mutate_while_poll_is_blocked(
            reactor: &IoUringReactor,
            mutate: impl FnOnce() -> io::Result<()>,
        ) -> Events {
            std::thread::scope(|scope| {
                let (polled_tx, polled_rx) = mpsc::channel();
                let polling = scope.spawn(move || {
                    let mut events = Events::with_capacity(4);
                    let result = reactor.poll(&mut events, None);
                    let _ = polled_tx.send(());
                    (result, events)
                });
                let start = Instant::now();
                let entered = loop {
                    if reactor.ring.try_lock().is_none() {
                        break true;
                    }
                    if start.elapsed() >= WATCHDOG {
                        break false;
                    }
                    std::thread::yield_now();
                };
                if !entered {
                    let _ = reactor.wake();
                    let _ = polling.join();
                    panic!("poll(None) never acquired the ring");
                }

                let (mutated_tx, mutated_rx) = mpsc::channel();
                let watchdog = scope.spawn(move || {
                    let completed = mutated_rx.recv_timeout(WATCHDOG);
                    if completed.is_err() {
                        let _ = reactor.wake();
                    }
                    completed
                });
                // The next poll cycle, on this thread, submits what the
                // mutation requests. The poller's exit can cancel its PollAdds.
                let result = mutate();
                let _ = mutated_tx.send(());
                let mutated = watchdog.join().expect("watchdog panicked");
                let polled = polled_rx.recv_timeout(WATCHDOG);
                if polled.is_err() {
                    let _ = reactor.wake();
                }
                let (poll_result, events) = polling.join().expect("poller panicked");
                mutated.expect("mutation required an external wake to interrupt poll(None)");
                result.expect("mutation failed");
                polled.expect("interrupted poll did not finish after the mutation");
                assert_eq!(poll_result.expect("poll failed"), events.len());
                events
            })
        }

        fn expect_readiness(
            reactor: &IoUringReactor,
            mut events: Events,
            token: Token,
            interest: Interest,
        ) {
            let start = Instant::now();
            loop {
                if events
                    .iter()
                    .any(|event| event.token == token && event.ready.contains(interest))
                {
                    return;
                }
                let remaining = WATCHDOG
                    .checked_sub(start.elapsed())
                    .expect("mutation lost the requested readiness");
                reactor
                    .poll(&mut events, Some(remaining))
                    .expect("readiness poll failed");
            }
        }

        #[test]
        fn register_interrupts_blocking_poll_and_preserves_readiness() {
            let Some(reactor) = tests::new_or_skip() else {
                return;
            };
            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            let token = Token::new(801);
            let events = mutate_while_poll_is_blocked(&reactor, || {
                reactor.register(&left, token, Interest::READABLE)
            });
            assert!(events.is_empty(), "internal wake became user readiness");
            assert_eq!(reactor.registration_count(), 1);

            right.write_all(b"ready").expect("publish readable data");
            expect_readiness(&reactor, events, token, Interest::READABLE);
            reactor.deregister(token).expect("deregister source");
        }

        /// As epoll does. The poll must not return empty for the wake-up that
        /// the registration needed, and leave the event to the next call.
        #[test]
        fn a_blocked_poll_reports_a_ready_source_registered_meanwhile() {
            let Some(reactor) = tests::new_or_skip() else {
                return;
            };
            let reactor = std::sync::Arc::new(reactor);
            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            right.write_all(b"ready").expect("publish readable data");
            let left = std::sync::Arc::new(left);
            let token = Token::new(804);
            // Runs while the poll handles its wake-up. Its first look at the
            // requests is over by then, so only a second one finds the source.
            let (registrar, source) = (reactor.clone(), left.clone());
            *reactor.before_wake_rearm.lock() = Some(Box::new(move || {
                registrar
                    .register(&*source, token, Interest::READABLE)
                    .expect("register during the poll");
            }));
            reactor.wake().expect("wake the poll");
            let mut events = Events::with_capacity(4);
            reactor
                .poll(&mut events, Some(Duration::from_secs(10)))
                .expect("poll");
            assert!(
                events
                    .iter()
                    .any(|event| event.token == token && event.ready.is_readable()),
                "the blocked poll returned without the source: {events:?}"
            );
            reactor.deregister(token).expect("deregister source");
        }

        #[test]
        fn modify_interrupts_blocking_poll_and_delivers_new_interest() {
            let Some(reactor) = tests::new_or_skip() else {
                return;
            };
            let (left, _right) = UnixStream::pair().expect("unix stream pair");
            let token = Token::new(802);
            reactor
                .register(&left, token, Interest::READABLE)
                .expect("register idle reader");
            let events = mutate_while_poll_is_blocked(&reactor, || {
                reactor.modify(token, Interest::WRITABLE)
            });
            assert_eq!(reactor.registration_count(), 1);
            assert!(events.iter().all(|event| event.token == token));
            expect_readiness(&reactor, events, token, Interest::WRITABLE);
            reactor.deregister(token).expect("deregister source");
        }

        #[test]
        fn deregister_interrupts_blocking_poll_and_removes_readiness() {
            let Some(reactor) = tests::new_or_skip() else {
                return;
            };
            let (left, mut right) = UnixStream::pair().expect("unix stream pair");
            let token = Token::new(803);
            reactor
                .register(&left, token, Interest::READABLE)
                .expect("register idle reader");
            let mut events =
                mutate_while_poll_is_blocked(&reactor, || reactor.deregister(token));
            assert!(events.is_empty(), "internal wake became user readiness");
            assert_eq!(reactor.registration_count(), 0);

            right.write_all(b"stale").expect("publish unregistered data");
            reactor
                .poll(&mut events, Some(Duration::ZERO))
                .expect("poll after deregistration");
            assert!(events.is_empty(), "deregistered token became ready");
        }
    }
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "io-uring"))]
pub use imp::IoUringReactor;

#[cfg(not(all(any(target_os = "linux", target_os = "android"), feature = "io-uring")))]
mod imp {
    use super::super::{Events, Interest, Reactor, Source, Token};
    use std::io;

    const UNSUPPORTED_MESSAGE: &str = "IoUringReactor requires Linux or Android with the io-uring feature enabled; use create_reactor() for epoll fallback";

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED_MESSAGE)
    }

    /// Unsupported fallback for builds without the live io_uring backend.
    ///
    /// In the public `runtime::reactor` export graph this matters for Linux/Android
    /// builds without the `io-uring` feature. Other targets do not
    /// re-export `IoUringReactor` from `runtime::reactor`.
    #[derive(Debug, Default)]
    pub struct IoUringReactor;

    impl IoUringReactor {
        /// Create a new io_uring reactor.
        ///
        /// # Errors
        ///
        /// Returns `Unsupported` unless the build target is Linux or Android and the
        /// `io-uring` feature is enabled.
        pub fn new() -> io::Result<Self> {
            Err(unsupported())
        }
    }

    impl Reactor for IoUringReactor {
        fn register(
            &self,
            _source: &dyn Source,
            _token: Token,
            _interest: Interest,
        ) -> io::Result<()> {
            Err(unsupported())
        }

        fn modify(&self, _token: Token, _interest: Interest) -> io::Result<()> {
            Err(unsupported())
        }

        fn deregister(&self, _token: Token) -> io::Result<()> {
            Err(unsupported())
        }

        fn poll(
            &self,
            _events: &mut Events,
            _timeout: Option<std::time::Duration>,
        ) -> io::Result<usize> {
            Err(unsupported())
        }

        fn wake(&self) -> io::Result<()> {
            Err(unsupported())
        }

        fn registration_count(&self) -> usize {
            0
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[cfg(unix)]
        use std::os::unix::net::UnixStream;

        fn assert_unsupported_contract(err: &io::Error) {
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert_eq!(err.to_string(), UNSUPPORTED_MESSAGE);
        }

        #[test]
        fn test_new_unsupported_returns_error() {
            let err = IoUringReactor::new().expect_err("io_uring should be unsupported");
            assert_unsupported_contract(&err);
        }

        #[test]
        fn test_cfg_off_contract_message_is_explicit() {
            let err = IoUringReactor::new().expect_err("cfg-off contract should be explicit");
            assert_unsupported_contract(&err);
        }

        #[cfg(unix)]
        #[test]
        fn test_register_modify_deregister_unsupported() {
            let reactor = IoUringReactor;
            let (left, _right) = UnixStream::pair().expect("unix stream pair");

            let err = reactor
                .register(&left, Token::new(1), Interest::READABLE)
                .expect_err("register should be unsupported");
            assert_unsupported_contract(&err);

            let err = reactor
                .modify(Token::new(1), Interest::WRITABLE)
                .expect_err("modify should be unsupported");
            assert_unsupported_contract(&err);

            let err = reactor
                .deregister(Token::new(1))
                .expect_err("deregister should be unsupported");
            assert_unsupported_contract(&err);
        }

        #[test]
        fn test_poll_and_wake_unsupported() {
            let reactor = IoUringReactor;
            let mut events = Events::with_capacity(4);

            let err = reactor
                .poll(&mut events, None)
                .expect_err("poll should be unsupported");
            assert_unsupported_contract(&err);

            let err = reactor.wake().expect_err("wake should be unsupported");
            assert_unsupported_contract(&err);
        }

        #[test]
        fn test_registration_count_zero() {
            let reactor = IoUringReactor;
            assert_eq!(reactor.registration_count(), 0);
        }
    }
}

#[cfg(not(all(any(target_os = "linux", target_os = "android"), feature = "io-uring")))]
pub use imp::IoUringReactor;
