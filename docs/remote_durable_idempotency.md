# Restart-durable remote idempotency

`remote::durable` provides an opt-in journal and runtime adapter for one named
remote computation. It addresses `asupersync-bi2462.125` and the remote
idempotency requirement in the comprehensive plan. Existing registrations and
V1–V3 wire formats keep their current behavior.

The adapter syncs a reservation before calling the application handler and
syncs its terminal outcome before returning that outcome. An authenticated
retry with the same peer, key, and input can therefore recover a completed
result after a process restart, including when the original connection failed
before delivering the response.

The samples below need the `tls` feature of `asupersync`.

## What a retry means

| Retained state | Same peer, key, and input | Different input for the retained key |
| --- | --- | --- |
| No reservation | Reserve capacity, sync a reservation, then execute once | A new key has no retained input to conflict with |
| Reservation without a terminal outcome | Refuse with `InDoubt`; the handler may already have performed effects | Refuse with `Conflict` |
| Unexpired terminal outcome | Return the exact decoded terminal outcome without executing the handler | Refuse with `Conflict` |
| Expired terminal outcome | A new reservation and execution are permitted | A new reservation and execution are permitted |

Pending reservations **never expire automatically**, including after restart.
A crash between an external effect and the terminal journal write cannot prove
whether the effect happened. Such a reservation remains an in-doubt fence. The
application must reconcile the effect with its own authoritative state; this
API does not clear that fence, reconstruct a future, or retry the effect.
Changing the key or discarding the journal would remove that protection.

The identity includes the certificate-bound `invocation.peer_node()`, the
idempotency key, and a domain- and length-bound SHA-256 input digest. Origin
metadata, remote task IDs, budgets, leases, and transport reconnects do not
change it. Each journal also binds its computation name, complete input/output
schema fingerprint, an independently provisioned 32-byte application version,
and every immutable limit in its authenticated header. Change the application
version when effect semantics change even if the payload schemas stay the same.

## Registering a computation

Create or reopen the journal during provisioning, before exposing the service.
Both operations perform synchronous I/O. The caller supplies the already-open
regular read/write file, authentication key, and clock. The adapter acquires no
ambient path, clock, entropy, or blocking-pool authority.

```rust,no_run
use asupersync::distributed::{HasSchema, SchemaDescriptor};
use asupersync::remote::durable::{
    DurableRemoteComputation, DurableRemoteError, DurableRemoteJournal,
    DurableRemoteLimits,
};
use asupersync::remote::{RemoteComputationRegistry, RemoteOutcome};
use asupersync::security::AuthKey;
use std::fs::File;
use std::sync::Arc;

struct Input;
struct Output;

impl HasSchema for Input {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("example.record-input.v1")
    }
}

impl HasSchema for Output {
    fn schema() -> SchemaDescriptor {
        SchemaDescriptor::primitive("example.record-output.v1")
    }
}

// Run synchronous provisioning on an appropriate blocking worker or before
// starting the runtime. The caller has already durably linked `file`.
fn provision(
    file: File,
    create: bool,
    application_version: [u8; 32],
    journal_key: AuthKey,
    epoch_millis: impl Fn() -> u64 + Send + Sync + 'static,
) -> Result<(RemoteComputationRegistry, Arc<DurableRemoteComputation>), DurableRemoteError> {
    let limits = DurableRemoteLimits {
        max_entries: 128,
        max_peer_entries: 32,
        max_input_bytes: 64 * 1024,
        max_outcome_bytes: 64 * 1024,
        max_retained_bytes: 8 * 1024 * 1024,
        max_journal_bytes: 64 * 1024 * 1024,
        retention_ms: 24 * 60 * 60 * 1000,
    };
    let journal = if create {
        DurableRemoteJournal::create::<Input, Output>(
            file, "example.record.v1", application_version, journal_key, limits,
        )?
    } else {
        DurableRemoteJournal::open::<Input, Output>(
            file, "example.record.v1", application_version, journal_key, limits,
        )?
    };
    let owner = Arc::new(DurableRemoteComputation::new(journal, epoch_millis));
    let mut registry = RemoteComputationRegistry::new();
    owner.register::<Input, Output, _, _>(&mut registry, |_cx, invocation| async move {
        // Application work belongs here. The example returns a small receipt;
        // an effectful handler should await its own owned operations and return
        // an outcome only when it can describe their terminal result.
        RemoteOutcome::Success(invocation.request().input.data()
            .iter().copied().take(16).collect())
    })?;
    Ok((registry, owner))
}
```

Bind this registry with the existing `RemoteComputationService`, TLS acceptor,
and certificate-bound `RemotePeerAdmissionPolicy`. Grant the named computation
only to the intended peers. The invocation's `Cx` must carry an explicit
blocking pool, for example from a runtime configured with
`RuntimeBuilder::current_thread().blocking_threads(0, 2)`. Missing capability
refuses the call before a reservation is written. There is no inline disk-I/O
or detached-thread fallback.

`register` verifies the handler's schemas against the journal before installing
it. `call` exposes the same adapter path for applications that compose a custom
registered handler. A handler returns an explicit `RemoteOutcome`; success,
failure, cancellation, and panic *outcomes* can be persisted if they round-trip
through the existing strict wire codec. An actual future panic or a dropped
future after reservation leaves an in-doubt fence.

The registered wrapper maps journal and admission errors to the existing remote
execution-failure response. The wire does not attest which persistence backend
an operator installed. Existing clients keep their conservative automatic retry
policy; this adapter does not advertise a new retry capability or alter the
framework's separate in-memory idempotency cache. A custom local wrapper can
inspect the typed `DurableRemoteError` from `call` when it needs a more specific
application response.

## Ownership, bounds, and recovery

One invocation owns the journal at a time, including across cloned registration
closures. Concurrent calls return `Busy` without allocating a waiter queue.
Reservation and terminal writes run through `spawn_blocking_drained`; their
independent joins retain actual queued/running disk ownership after a network
waiter is dropped. The application future is awaited inline. Completed durable
receipts survive an observed late invocation cancellation through the normal
native task completion policy. A non-preemptible filesystem call can still
delay region drain.

Each pending key reserves the full `max_outcome_bytes` allowance in memory and
the largest possible terminal record on disk before execution is admitted.
Another request cannot spend that terminal capacity. The outcome bound counts
encoded JSON bytes, including its framing and escaped or numeric payload
representation; it is not a raw success-payload bound. Oversized or unencodable
outcomes leave their reservation in doubt and are never reported as committed.
The remote service's frame limit separately bounds the complete response
envelope; provision it consistently with the journal's encoded-outcome limit.

The retained-entry and per-peer limits bound index metadata. The retained-byte
limit counts cached encoded allocation capacity and pending outcome allowances;
transient record buffers, decoded/returned outcomes, and caller-owned tokens have
separate lifetimes. Expiring a completed result frees its retained key and cache charge.
It does not automatically reclaim append-only disk space. Reaching the disk
bound refuses new reservations while preserving capacity already reserved for
completion. Explicit replacement-file compaction can recover space occupied by
expired results without removing unresolved requests or retained replay state.

The clock must return trusted milliseconds from a consistent epoch across
restarts. A backward observation refuses work. Completion time starts the
positive retention interval; forward jumps can expire completed results.
Reopening restores the last persisted timestamp. A later timestamp seen only
by a replay or refused call is an in-process floor, so a fresh runtime's relative
clock or a peer-supplied timestamp is not an acceptable clock source.

The caller is responsible for durable directory linkage, access controls, and
exclusive ownership of the supplied file. The journal retains an exclusive
file lock; cloned handles or writers ignoring the lock violate that ownership.
Its authentication protects the provisioned header, record lengths, sequence,
and chained contents. It does not encrypt outcomes or detect replacement with
an older authenticated prefix without an independently retained head.

On reopen, every complete bounded record is authenticated and replayed before
the recovered state is exposed. An incomplete trailing record is preserved and
puts the owner in `ReadOnlyTail`: exact unexpired terminal replay remains
available, while new writes are refused until explicit replacement-file recovery.
A complete corrupt record rejects the
whole open. Write/sync uncertainty or an external length change poisons the
current owner, including cached replay, until it is reopened. A failed append
is not evidence of rollback; reopening can recover a complete synced result or
an unresolved reservation.

## Restoring writes after an incomplete append

`DurableRemoteJournal::recover_tail(replacement, publish)` provides an explicit
way to resume service after reopening into `ReadOnlyTail`. It copies the exact
authenticated prefix into an empty caller-owned replacement, re-authenticates
every copied record with the existing decoder, checks the configuration,
sequence and chained head against the current owner, and syncs the replacement
before publication. The original file is never truncated or overwritten.

An incomplete terminal record remains a pending reservation. Recovery does not
infer its outcome, clear its key, run the handler, or grant permission to repeat
the external effect. The existing `prepare_reconciliation` / `reconcile` path
can establish its result after recovery, subject to its independent application
fencing requirements. Other new requests can once again obtain durable
reservations. A complete, authentic terminal record is already replayed by
ordinary reopen; complete corruption remains fatal.

Recovery accepts only `ReadOnlyTail`. A `Poisoned` owner must be dropped and
reopened first, and a writable journal does not need this operation. Live
execution or reconciliation permits refuse `Busy`. Keep all other owners and
writers fenced throughout recovery. The original observed file length is
checked before copying and again before publication. Same-length changes to the
authenticated prefix are detected by verification against the owner's retained
head. The incomplete suffix is excluded from the replacement without being
interpreted as application state.

The publication callback has the same contract as compaction: atomically replace
the authoritative path with the prepared replacement and durably sync its
directory linkage before returning success. Both files remain locked throughout
that callback. Do not expose the replacement early or keep a service using the
old path. Immediately before the callback, the old owner is poisoned; an error
or panic can occur after a successful rename, so recovery requires reopening
the authoritative path rather than assuming that publication rolled back.
Preparation failures do not publish anything. Source read/length uncertainty or
a mismatched authenticated prefix poisons the owner; replacement write/sync
failure leaves the original read-only file available.

The returned `DurableRemoteRecoveryReport` records the full source length, copied
prefix length, excluded tail length, unchanged record count, and current retained
entry count. All retained outcomes keep their original expiry and every pending
request keeps its full completion capacity. Recovery does not expire records,
advance the clock, or append a new record, so it works even when all remaining
disk capacity is reserved for pending completions. Existing persisted clock
floors and later in-process clock/cache observations are preserved. As with
ordinary reopen, transient observations are not made durable by this operation.
The current journal format and its original record bytes remain unchanged.

Inside a runtime, use
`DurableRemoteComputation::recover_tail(&cx, replacement, publish).await`.
It requires the explicit blocking capability and uses the same exclusive owner
slot as execution, reconciliation and compaction. Cancellation before the worker
claims the job leaves both files unchanged. After claim, copying, verification
and publication form one non-preemptible operation. Dropping the waiting future
does not release either file or the journal while the worker is queued/running.
A published replacement remains committed after late cancellation. No clock
callback, resolver, application handler, hidden path lookup or background retry
is invoked.

Focused engine tests cover every cut position of a terminal record, exact prefix
preservation, independent reconciliation, fully reserved journal capacity,
persisted and transient clocks, wrong posture/live owners, source modification,
replacement write/sync failures, publication error/panic, complete corruption,
and real atomic file replacement followed by reopen. Native runtime tests cover
blocking admission and queued/running cancellation ownership. These tests are
authored until executed; they do not by themselves establish power-loss behavior
for a particular filesystem.

## Reclaiming journal capacity

`DurableRemoteJournal::compact(replacement, now_millis, publish)` writes a fresh
authenticated journal into a caller-supplied empty regular read/write file. It
retains every unresolved reservation and every unexpired terminal outcome,
including the original input digest, outcome bytes, and expiry. It preserves
the reserved disk and memory allowance for completing each pending request.
Compaction never grants another execution permission or resolves an uncertain
effect. Live execution or reconciliation permits return `Busy`; incomplete-tail
and poisoned journals refuse compaction.

The caller retains pathname authority. Provision a distinct replacement on a
filesystem that supports atomic replacement of the authoritative journal path,
with the intended permissions. The module locks both files, completely writes
and syncs the replacement, then invokes the supplied callback exactly once.
That callback must atomically publish that exact file and durably sync its
directory linkage before returning `Ok(())`. It must not publish the replacement
early, alter either file, or leave another service writing the old journal.
For example, a Unix application can rename an exclusively provisioned sibling
file over its journal path and then sync the parent directory. Filesystem and
platform guarantees remain part of the application's provisioning contract.

Preparation failure leaves the source file unchanged. Normal clock observation
can still advance the in-process floor and expire its terminal cache. A failed
source-length check poisons the owner. Before invoking the publication callback,
the module also poisons the old owner: a callback error or panic may happen
after the rename succeeded. In that case, drop the owner and reopen the
authoritative path to discover the durable state; do not continue appending to
the old handle or assume publication rolled back. After a successful callback,
the new owner is installed without a further fallible operation. A crash around
atomic publication can recover the original complete journal or the complete
replacement, both of which preserve every pending fence and retained outcome.

The replacement persists the trusted clock floor even if all completed entries
expired. This uses an authenticated, canonical clock record with no request
identity or payload. Older library versions reject compacted journals; ordinary
journals written without compaction retain their existing encoding. Compaction
does not change the remote V1–V3 protocol or the journal's authenticated identity
and limits. Rebuilt terminal records keep their original expiry rather than
starting a fresh retention window.

The immutable file limit also bounds the candidate, including its clock record
and all reserved completions. If retained work cannot fit with that record,
compaction returns `Limit` without publishing. A journal containing only retained
work may not become smaller. Provision temporary disk capacity for both files;
preparation also holds a second bounded entry/outcome cache, so peak retained
memory can approach twice `max_retained_bytes`, plus bounded metadata and record
buffers. There is no automatic rotation, deletion, repair, or truncation.

For a journal already owned by `DurableRemoteComputation`, use
`owner.compact(&cx, replacement, publish).await`. It takes the same exclusive
slot as execution and reconciliation and runs all preparation and publication
on `spawn_blocking_drained`. Missing blocking capability refuses before I/O.
Cancellation before the worker claims the job leaves both files unchanged;
after claim, the operation and publication are a single non-preemptible
boundary. Dropping its async waiter cannot release the slot, files, or region
obligation before that worker retires. A committed replacement survives late
cancellation, while publication uncertainty returns a poisoned owner to the slot.

## Discovering pending work after restart

A restarted service can enumerate its unresolved reservations with
`DurableRemoteJournal::pending_page(cursor, scan_limit)`. When a journal already
belongs to an adapter, use `owner.pending_page(cursor, scan_limit)` on the
`Arc<DurableRemoteComputation>`. This closes the discovery step of
`asupersync-bi2462.125`: the application no longer needs to remember every pending
key outside the authenticated journal before it can begin reconciliation.

Each `DurableRemotePendingEntry` contains the authenticated peer, idempotency key,
original input length and digest, and reservation sequence. It contains no input
payload or terminal outcome. The application uses this metadata to locate its
own original input and authoritative effect records. Discovery neither grants
permission to run a handler nor proves that an external operation has stopped.

The scan visits entries in deterministic peer/key order. Its limit is a work
budget, not a requested number of pending results: every visited entry counts,
including completed entries. The accepted range is `1..=256`, exposed as
`DURABLE_REMOTE_PENDING_PAGE_LIMIT`, with at most one additional index lookahead.
A page can therefore have no pending entries and still have a continuation.
Follow `next` until it is `None`; `scanned` reports the work charged to the page.

```rust,no_run
use asupersync::remote::durable::{
    DurableRemoteComputation, DurableRemoteError, DurableRemotePendingEntry,
};
use std::sync::Arc;

fn visit_pending(
    owner: &Arc<DurableRemoteComputation>,
    mut visit: impl FnMut(DurableRemotePendingEntry),
) -> Result<(), DurableRemoteError> {
    let mut cursor = None;
    loop {
        let page = owner.pending_page(cursor.as_ref(), 64)?;
        for entry in page.entries {
            visit(entry);
        }
        cursor = page.next;
        if cursor.is_none() {
            return Ok(());
        }
    }
}
```

Keep the visitor limited to collecting metadata or application lookup work
during a scan. Reconciliation or other journal activity can invalidate its next
page. Store any collected results within application-defined bounds; the API
bounds each page, not a caller's complete collection.

Both methods inspect the authenticated in-memory index synchronously. They do
no file I/O, sample no clock, expire no records, and start no handler or resolver.
The adapter method needs neither a `Cx` nor a blocking pool and does not wait for
ownership. A live execution or reconciliation permit returns `Busy`. The
adapter also returns `Busy` when its journal slot is contended or maintenance,
active handlers, mutation waiters, or queued/running disk jobs own it. This
applies to the default serialized owner and to owners configured with
`with_concurrency_limit`: recovery discovery requires all invocation slots to
be free, even if an active handler has temporarily released the journal itself.

The opaque continuation identifies one journal instance and an unchanged index
snapshot. An append, reconciliation, compaction or replacement, retention
expiry, or a later clock observation makes it stale. Even a refused call can
advance the observed clock without appending a record. Reopening a journal also
invalidates old cursors. A mismatched continuation returns `InvalidCursor`;
begin a fresh scan with `None` after the competing operation finishes. Cursors
cannot be serialized, hold no execution permission, and do not keep the journal
file locked or prevent reconciliation or replacement.

After identifying an entry, retrieve its original input, independently fence or
resolve the external effect, and use `prepare_reconciliation` followed by
`complete_reconciliation`, or the owned adapter's `reconcile`. Reuse the
authenticated peer and key from the entry. The normal reconciliation path still
checks the original input digest and persists the authoritative terminal
outcome before allowing later replay. Restart discovery from `None` after that
mutation; a page is metadata, not a durable recovery queue or a lease on a key.

A `ReadOnlyTail` journal can expose pending entries from its fully authenticated
prefix. Its incomplete suffix contributes no entries; restore writable
ownership with `recover_tail` before recording a reconciliation result. A
poisoned live owner refuses discovery with `NotWritable(Poisoned)` until the
application drops and reopens the authoritative journal. Discovery does not
repair, truncate, or promote uncertain bytes.

Focused regression tests cover bounded terminal-only pages, deterministic order,
cross-instance and stale cursors, live permits, failed writes and authenticated
tail recovery, real-file reopen followed by reconciliation, and the owned
adapter's active and queued concurrency exclusions. The restart journey checks
both the reconciled result's replay and the remaining entry's in-doubt fence.
These are authored validation targets; an execution receipt is still required.

## Publishing recovery through a running listener

V2, V3 and V4 listeners retain execution refusals separately from the durable
journal. For example, a restarted listener may cache an `ExecutionFailed`
response for an in-doubt operation. Reconciliation can later persist the actual
terminal result while that listener still has its earlier refusal. Waiting for
the transport TTL or replacing the listener is no longer the only way to expose
the established result.

The listener's local control handle now exposes
`prepare_rejection_recovery(peer, original_request)`. It returns an opaque,
single-use `RemoteServiceRejectionRecovery` only for a matching, unexpired
execution refusal. The peer, key, computation and exact encoded input must match
the request previously admitted over TLS. Active reservations, ordinary terminal
outcomes, different inputs or computations, missing peers and expired entries
produce no ticket. Capturing or dropping a ticket changes no cache state and
grants no execution permission.

A ticket exposes an authenticated `RemoteComputationInvocation` for the
existing durable recovery boundary. Its peer and canonical task ID come from
the retained cache identity. The remaining budget, lease and origin region/task
context comes from the operator's supplied request; it is not a reconstruction
of the original process's execution context or a durable lineage receipt.
Applications must still independently locate and fence the original external
effect.

Use `DurableRemoteComputation::reconcile_typed_json` for direct typed recovery
without constructing a separate registry. It validates the marker against the
journal, checks the original durable peer/key/input fence before deserialization,
and uses the same resolver, cancellation, encoding and drained persistence path
as `register_typed_json_reconciliation`. It returns the already encoded
`RemoteOutcome` that can be passed to the ticket.

```rust,no_run
use asupersync::Cx;
use asupersync::remote::{
    NodeId, RemoteComputationServiceHandle, SpawnRequest,
    TypedRemoteComputation, TypedRemoteLimits, TypedRemoteOutcome,
    TypedRemoteRecoveryRequest,
};
use asupersync::remote::durable::DurableRemoteComputation;
use std::future::Future;
use std::sync::Arc;

async fn publish_recovery<C, F, Fut>(
    service: &RemoteComputationServiceHandle,
    journal: &Arc<DurableRemoteComputation>,
    cx: &Cx,
    peer: &NodeId,
    original: &SpawnRequest,
    limits: TypedRemoteLimits,
    resolve: F,
) -> Result<bool, Box<dyn std::error::Error>>
where
    C: TypedRemoteComputation,
    F: FnOnce(Cx, TypedRemoteRecoveryRequest<C>) -> Fut + Send + 'static,
    Fut: Future<Output = Option<TypedRemoteOutcome<C::Output>>> + Send + 'static,
{
    let Some(ticket) = service.prepare_rejection_recovery(peer, original) else {
        return Ok(false);
    };
    let outcome = journal
        .reconcile_typed_json::<C, _, _>(
            cx, ticket.invocation().clone(), limits, resolve,
        )
        .await?;
    Ok(ticket.complete(outcome)?)
}
```

The resolver must return `None` while the external effect is unknown. An error
or cancellation during recovery leaves the pending journal fence intact under
the existing commit rules. Dropping the ticket leaves the transport refusal
unchanged. The ordinary application handler is never invoked by either recovery
operation. A known journal terminal replays without invoking the resolver.

`ticket.complete(outcome)` performs only conditional local cache publication;
it is not a persistence operation and cannot attest application evidence.
Only trusted operator code should call it, after independently establishing the
outcome or receiving it from durable reconciliation. Do not expose it as a wire
operation that accepts peer-asserted outcomes. The live listener still performs
its normal TLS, peer-grant and computation-authorization checks on every later
request.

Publication checks the original refusal generation, exact identity and expiry.
It uses the original listener timer source, including the original driverless
wall-clock fallback, rather than the operator task's ambient clock. A ticket
cannot replace an active operation, a later reused key, an already recovered
terminal or state whose listener ownership has ended. Its outcome must also
round-trip through the original strict response codec within the listener's
frame bound, allowing the largest task correlation ID on a later retry.
Oversized or malformed output leaves the refusal untouched.

A successful publication preserves the existing canonical ID, conflict fence,
capacity accounting and original expiry. It replaces the refusal with the
established terminal; it never removes the key or makes the handler executable
again. Two tickets may observe the same refusal, but only one can replace it.
Stale publication returns `false`; encoding failure returns an error. Neither
result undoes a durable journal commit, so applications may recover the saved
result again without repeating the effect. Normal retention expiry remains the
existing boundary after which the transport may admit a new attempt; the
journal independently enforces its own pending fences and retention policy.

This path changes no wire protocol, automatic client retry policy, journal
encoding or default registration behavior. It requires native TLS for the
listener ticket; direct typed journal reconciliation is available on native
targets without TLS.

## Validation targets

The journal unit module covers authenticated reopen, exact replay identity,
retention and in-doubt fences, reserved completion capacity, and injected
write/sync uncertainty using the same journal engine. Compaction regressions
cover exhausted capacity, exact retained expiry and identity, same-clock
completion ordering, indefinite pending fences, live permit refusal, canonical
clock records, failed preparation, and error/panic after publication starts.
Unix tests rename and reopen actual files, including a rename followed by a
reported failure. Adapter tests exercise real native pool ownership and task
cancellation, including queued cancellation and a dropped waiter during blocked
compaction publication on one and two async workers. `remote_durable_process`
terminates and restarts an actual authenticated service process at two distinct
boundaries: after durable completion but before its response, and after an
effect but before durable completion. Process termination establishes restart
behavior; it does not establish power-loss or filesystem conformance.

The `remote::service_recovery` unit tests exercise exact transport refusal
identity, competing and stale tickets, unchanged retention, weak cache lifetime,
the original clock source, expiry during outcome validation, strict codec bounds
and clock-destructor reentry. The live recovery journey in
`remote_typed_native` uses real mTLS connections and an actual journal file
across V2/V3/V4, one and two workers, and unified and sharded runtime state. It
checks unresolved and wrong-schema recovery, oversized publication, direct
saved-terminal replay, conditional publication on the same listener, and replay
after reopening the journal. Its seeded pending record models an uncertain
operation; it does not establish external-effect discovery. A separate native
V3 journey refuses recovery while a handler is parked and while its acknowledged
cancellation is still finishing asynchronous cleanup.

Execution receipts for this feature must include the default all-target check,
the `tls,test-internals` feature check, the complete `remote::durable` unit
module, unfiltered `remote_durable_process`, the existing remote wire/codec
compatibility targets, and unfiltered `runtime_abort_vs_cancel_semantics_audit`.

Listener recovery receipts also include `remote::service_recovery`,
`remote::typed`, and the unfiltered `remote_typed_native` integration target
with `tls,test-internals` enabled.
