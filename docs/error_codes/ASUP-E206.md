# ASUP-E206 - Callback Under a Lock

## Symptom

`[ASUP-E206]` means that code of the caller was about to run while its thread held
a lock of the runtime: a waker that is cloned, woken or dropped, a clock, or a
notifier of the timers or the I/O driver. If that code touches the same object
again, the thread waits for itself, and the program hangs without a message.

Only builds with debug assertions or `lock-metrics` look for it. With
`lock-metrics` or `test-internals` it is a panic. Otherwise it is one warning per
place in the trace, after the thread has released the lock, and the program goes
on.

## Probable Causes

- A primitive of the runtime calls a waker or another callback before it releases
  its state.
- A value that owns a waker is dropped inside the locked section, for example by
  an assignment over the old one.

Your own code is not the cause: a callback may use any primitive of the runtime.

## Fix

If you use asupersync, report the whole line. It names the callback, the place
that calls it and the place that took the lock.

If you work on asupersync:

- Move the waker out of the locked state, release the lock, then wake or drop it.
  Use two statements: take it with `let waker = self.state.lock().waker.take();`,
  and wake it in the next one. In a single statement the guard lives until the
  end, so the waker runs under the lock.
- Clone the waker of the task before you take the lock.
- Read a clock before you take the lock.
- Keep state in `sync::counted::Mutex`, wakers as `StoredWaker`, and call
  `before_callback` ahead of every other callback.

## Example

```text
[ASUP-E206] a wake at src/sync/notify.rs:512:19 runs code of the caller while this
thread holds a lock of the runtime, taken at src/sync/notify.rs:498:38
```

## Related

- `ASUP-E205`
- `ASUP-E402`
