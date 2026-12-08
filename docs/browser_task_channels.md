# Region-owned browser task channels

`RegionHandle.createTaskChannel<T>()` connects browser application producers
and consumers through a bounded JavaScript queue. `send(value)` waits for
admission; `receive()` returns either `{ done: false, value }` or EOF
`{ done: true }`. Values keep their exact identity, including `undefined`,
thenables and objects that resemble an `Outcome`.

`reserve()` claims capacity **before** the producer builds its value. A granted
`BrowserTaskChannelPermit<T>` has two synchronous methods:

| Method | Effect |
| --- | --- |
| `commit(value)` | Converts its one capacity credit into an accepted value. Returns `BrowserOutcome<void>`. It can succeed only once. |
| `release()` | Returns an unused credit. Safe to repeat, including after commit or owner cancellation. |

This implements the browser SDK's high-level ownership and cancellation goal
in bead `asupersync-umelq.9.3` and the channel surface in the
[comprehensive browser plan](plans/plan_to_build_asupersync_in_wasm_for_use_in_browsers.md).
The queue and permits live in JavaScript. One real SDK task owns their lifetime
through the existing WASM task ledger; values and reservations do not cross a
Rust channel or obligation ABI.

## Build a value only after capacity is owned

```ts
import type {
  BrowserOutcome,
  BrowserTaskChannel,
} from "@asupersync/browser";

async function enqueuePrepared<T>(
  channel: BrowserTaskChannel<T>,
  prepare: (signal: AbortSignal) => Promise<T>,
  signal: AbortSignal,
): Promise<BrowserOutcome<void>> {
  const reserved = await channel.reserve({ signal });
  if (reserved.outcome !== "ok") return reserved;

  const permit = reserved.value;
  try {
    signal.throwIfAborted();
    const value = await prepare(signal);
    signal.throwIfAborted();
    return permit.commit(value);
  } finally {
    permit.release();
  }
}
```

Call this helper from `scope.runTask(signal => enqueuePrepared(..., signal))`
while a consumer receives from the channel. The callback must return all of
its asynchronous preparation work so owner shutdown can join it. `runTask`
treats a returned `BrowserOutcome` as an ordinary result value; inspect the
outer task result and, on success, this helper's result.

A preparation rejection still releases its unused permit. Cancellation of
the helper's signal stops a pending reservation. After a grant, the permit is
explicitly owned: a later abort of that **wait signal** does not silently
revoke it. The signal checks in this example cancel preparation before commit;
`finally` returns unused capacity. Closing the channel's scope or runtime
always revokes its uncommitted permits.

JavaScript aliases refer to the same permit. They do not create another
capacity credit. There is no implicit drop based on garbage collection; use
`release()` in `finally`. Committing a released or previously committed permit
returns `invalid_handle`. Committing an owner-revoked permit returns its
recorded cancellation or failure. Failed commit leaves the value with the
caller; the SDK never snapshots, transfers or disposes the payload.

## Capacity, fairness and delivery order

`capacity` counts **buffered values plus granted, uncommitted permits**. Its
default is 16 and its maximum is 65,536. Holding a permit can block producers
even when the visible buffer is empty, because that capacity already belongs
to the permit holder.

`send()` and `reserve()` enter one FIFO admission queue. They also share
`maxPendingSends`, which defaults to 64 and accepts values from 0 through 64.
Exceeding it returns a transient `capability_denied` outcome. Zero allows
immediate operations and refuses any operation that would need to wait,
including an otherwise ready operation parked for the owned fairness turn.
`maxPendingReceives` separately bounds waiting consumers.

FIFO admission does not assign a delivery position to a reservation. If A
reserves, B reserves, B commits, and A commits, consumers receive B's value
before A's. An ordinary send may similarly deliver before an earlier permit
whose producer is still preparing its value. Pending send/reserve requests
cannot bypass each other's admission order. Receivers keep FIFO order.

Reservation grants count toward the existing channel fairness budget. A
continuously ready loop yields through the owned host timer after 64
admissions/receives when a complete timer pair exists. The permit's commit
itself remains synchronous; receiving its buffered value may wait for that
turn. Item counts bound the SDK's retained values and credits; applications
still control payload byte sizes and memory used during preparation.

## Graceful close and owner shutdown

`channel.closeSender()` immediately fences new sends and reservations and
rejects their pending admission waits. Buffered values remain readable, and
already granted permits may still commit or release. EOF waits until every
such permit is retired and every buffered value is consumed. Consequently,
an abandoned permit deliberately keeps graceful completion pending.
`channel.completed` additionally joins the lifetime task's ABI retirement.

`channel.cancel()`, scope close and runtime close revoke every live permit,
discard unread buffered values and settle pending sends, reservations and
receives. Pending send slots clear their payload references even if signal
listener cleanup must be retried. The existing `BROWSER_OPERATIONS` owner
retains shutdown responsibility until host cleanup and real task retirement
succeed. `closeAsync()` joins that work; synchronous owner close requests it
without awaiting it.

A value that was successfully committed cannot be retracted by a later wait
abort or cleanup failure. A successful commit means admission, not delivery:
owner cancellation may discard an unread buffered value. Consumed values
already belong to the application and cannot be rolled back.

If cleanup or ABI publication refuses, retry `channel.cancel()` or the owning
scope/runtime's `closeAsync()`. A retry never regrants a revoked permit,
repeats an accepted value, or changes the first `completed` receipt.

## Executable coverage

```sh
node --max-old-space-size=384 --unhandled-rejections=strict \
  --experimental-vm-modules --test --test-concurrency=1 \
  scripts/test_browser_task_channel.mjs
```

The harness executes the actual TypeScript SDK source after Node's type
stripping, the checked-in JavaScript/WASM ownership ledger, native Node abort
signals and host timers. Reservation cases cover shared FIFO and pending
quotas, grant/abort races, permit aliases, graceful close, scope/runtime
revocation and rejected retirement followed by retry. This evidence does not
claim a Rust rebuild, browser-engine execution or a native Rust channel ABI.
