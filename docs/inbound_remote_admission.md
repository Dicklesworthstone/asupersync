# Inbound remote execution admission

The listener can cap all authenticated exchanges from each configured logical
peer. Handlers can additionally share execution, input-byte, queue and priority
limits through `distributed::remote_owned::RemoteServiceAdmission`. A caller can
limit its own open calls: see
[The calling side](#the-calling-side-a-transport-with-its-own-limits).

## Listener-wide authenticated-peer limits

Set `RemoteComputationServiceConfig::with_max_exchanges_per_peer(Some(limit))`
to bound the active exchanges charged to each certificate-authenticated logical
peer. The default `None` preserves existing behavior. `Some(0)` refuses every
authenticated exchange. Configured V3 servers accept the same optional top-level
field in their existing schema-version-2 TOML file:

```toml
max_connections = 256
max_connections_per_ip = 64
max_exchanges_per_peer = 8
```

This gate covers every registered handler and protocol version, including V1
requests and V2/V3 cached replies. It runs after the bounded initial frame and
certificate-bound peer admission, before computation dispatch, child-region
creation or idempotency admission. A saturated peer receives the existing typed
`AdmissionDenied` response without invoking a handler or creating a retained
request record. The quota is selected by the granted hello identity; a request's
asserted origin or source IP cannot select a different account. Separately granted
logical aliases have independent quotas even if they share a certificate. Counter
storage is fixed by the configured peer grant set.

An exchange keeps one slot until its response is flushed and all of its admitted
descendants and finalizers have finished. Disconnecting or force-closing its
transport cannot free that slot while child cleanup is still running. V3 renewal
and cancellation commands use the session's existing slot, so they remain usable
when its peer is at capacity. `handle.active_exchanges_for_peer(&peer)` reports
the current charge; `None` means the gate is disabled or that peer is not granted.

The listener limit and the handler limits below count different work. A cached
reply uses a listener slot while being sent but does not start another handler.
A handler waiting in the application admission queue still occupies its listener
slot. Configure the listener cap high enough for the intended active and waiting
requests. Keep the separate global/per-IP connection, handshake, initial-frame,
frame-size and idempotency-retention limits: the peer gate begins after TLS and
the first frame, and does not bound unauthenticated connections or total memory.

## Handler execution limits

`distributed::remote_owned::RemoteServiceAdmission` adds peer-specific execution
limits to handlers in the existing `RemoteComputationRegistry`. It complements
the outbound `RemoteExecutor`; its counters are independent of caller-side gates.
Neither API silently changes existing `spawn_remote`, registry, or listener users.

Construct it with `RemoteAdmissionLimits` and a bounded iterable of
`(NodeId, RemotePeerLimits)`. Register each protected handler with
`admission.register::<InputSchema, OutputSchema, _, _>(&mut registry, name,
ChildRegionSpec::inherit(), handler)`. The schemas, name, and raw invocation type
are unchanged. Build the usual certificate-bound peer policy from that registry
and run the existing mTLS computation service. The type is also usable through
explicit local registry dispatch; that route relies on its caller's admitted
session and is not proof of network authentication.

All registrations using the same admission object, and every clone of that
object or registry, share aggregate and per-logical-peer invocation/input-byte
limits. A request origin string cannot switch accounts: only the invocation's
admitted session peer selects its quota. Explicit TLS grants remain necessary;
quotas do not grant execution authority or discover network destinations. Aliases
for the same physical principal are independently provisioned logical peers.

The first dispatch poll checks cancellation, configured peer, original payload
length, and all shared limits before user code is invoked. Ordinary `register`
refuses saturation without queues, implicit retries, or priority scheduling.
Unknown peers are refused even if the surrounding service accidentally grants
them the computation. An empty request may use zero byte allowance; zero invocation
capacity denies it. No runtime spawn/region authority means refusal, not fallback.

## Ownership and cancellation

An admitted request transfers its one charge into a runtime-owned coordinator.
The coordinator opens a child region, spawns the user handler there, and awaits
both handler completion and subtree/finalizer close. The whole coordinator future
is destroyed before its charge is released. Body errors and panics do not skip
close; a returned value is not enough for Success when cancellation or cleanup
failed. Factory/destructor/subtree panics retain Panicked classification with
payload-free adapter messages. Application-returned outcomes/errors otherwise
retain their existing form.

The dispatch waiter observes its Cx cancellation explicitly. Dropping that waiter
also requests cancellation of the coordinator. The coordinator keeps the request
charged while remaining work drains, even when the network result receiver no
longer exists. No cleanup task is detached from the runtime. User code must keep
owned work under the supplied child Cx; captured external contexts can create
work outside this ownership boundary. Deliberate forgetting, forced teardown,
and indefinitely blocking code do not acquire a fabricated drain guarantee.

`usage()` and `peer_usage()` expose current logical charges. `close_admission()`
permanently refuses new executions without cancelling already admitted work.
Existing V3 cancellation, renewal and terminal collection do not acquire a new
execution slot. The service's separate connection/frame/control limits still
apply. V2/V3 duplicate terminal replay is not a new execution; closing admission
does not erase already retained replies. A quota refusal is an ordinary Failed
outcome and may itself be retained by the existing idempotency policy. Retrying
with the same key does not automatically retry execution after capacity changes.

## Explicit bounded backpressure and reservations

`RemoteServiceAdmission::new_queued(limits, peers, queue_limits)` opts into waiting.
`RemoteQueueLimits` independently bounds total/per-peer waiting count and declared
original input bytes. Zero queue capacity denies waiting but does not prevent
immediate admission. Use `register_waiting(..., child_spec, wait_timeout, handler)`
for selected computations. Ordinary `register` still refuses saturation. Both
registration modes and all clones share the SAME active counters and queue.

The wait queue starts no extra coordinator and does not invoke or decode through
the user handler. Original request input stays with its dispatch future and is
charged while waiting. On admission it moves to the active accounting domain,
retained through the existing handler/subtree cleanup. These are two independent
bounded domains, not double charging or an exact bound on frame copies/RSS.

Waiters use the context's explicit timer and cancellation observer. Cancellation,
disconnect/drop, closure and deadline remove a waiter without user execution.
Closing wakes pending waiters; their waiting charges remain visible until the
owning futures poll or drop. A cancelled active operation does not release quota
until its complete coordinator is destroyed, so its queued successor cannot run
merely because a cancellation request was sent. Existing V3 control operations
and retained terminal replay do not enter this queue. Admission timeouts/refusals
are Failed outcomes subject to existing idempotency retention, not automatic retry.

With `new_queued`, order is FIFO within a logical peer and oldest feasible head
across peers. A peer blocked by its own active quota does not block another peer.
A byte-heavy head blocks later requests for its own peer, but another peer may
progress. No priority/control-authority promotion or starvation bound is promised.
Queue selection/removal uses bounded scans; throughput has not been benchmarked.
On an enabled queue, immediate admissions cannot overtake an eligible waiter or
an earlier same-peer waiter. Never-polled futures allocate no queue ticket.

Outbound `RemoteExecutor::new_queued` uses the same mechanism. Its `reserve(&cx,
&node, input_len, wait_timeout)` returns a non-cloneable `RemoteReservation` for
that exact node and length. Hold it to retain active quota, drop it to release,
or consume `reservation.run(&cx, computation, input, run_config)`. A size mismatch
never dispatches. Execution uses the existing scope/proxy shares of ONE charge;
external caller drop does not recycle it while the proxy is draining. Issued
reservations remain valid after admission closes, as already-admitted work does.
`run_waiting` combines reservation and execution. Waiting and execution intervals
are separately explicit; no new interval extends the inbound service lease.
`queue_usage()` / `peer_queue_usage()` report waiting charges separately from
active `usage()`. Direct unwrapped APIs still bypass this opt-in budget.

## Locally assigned priority with bounded bypass

Construct `RemoteServiceAdmission::new_prioritized(limits, peers, queue_limits,
RemotePriorityPolicy { max_bypass: 2 })` to enable `Background`, `Normal`, and
`Urgent` application classes. Register selected computations using
`register_waiting_with_priority(..., child_spec, wait_timeout, priority, handler)`.
The operator chooses the class once at registration. The class is never parsed
from a client's payload, request origin, or new wire field. Existing computation
grants determine which registered handlers a peer may call. There is no Control
class: application priority does not confer protocol-control authority.

Priority mode uses FIFO within each peer/class, then chooses the highest-priority
feasible head with enrollment-order ties. It may overtake earlier work in another
class for the same peer. Every other successful queued admission increments a
waiting request's bounded bypass count, including while that request is not
feasible. Once its count reaches `max_bypass`, the oldest feasible promoted head
outranks every ordinary class. Polling, waking, cancellation and completion do
not themselves advance that count. The count saturates rather than wrapping.
Zero promotes immediately. With only Normal requests the existing FIFO selection
is preserved; old `new_queued` constructors never opt into priorities silently.

For example, with one execution slot and `max_bypass: 2`, Background can be passed
by two newly admitted Urgent requests; once promoted and feasible, a younger
Urgent cannot pass it again. Older feasible promoted heads can still precede it.
This is an admission-order bound, NOT a wall-clock bound or a claim of fairness
for requests that cannot currently fit. An unpolled selected waiter, a larger
same-class head, or an indefinitely retained active reservation can delay work.
One bounded queue scan selects a head; one bounded pass ages remaining entries
per queued admission. No performance improvement is claimed without measurements.

Immediate, ordinary waiting and priority registrations share the SAME active and
waiting ceilings. Urgent cannot overbook, evade byte bounds, reserve a control
slot, extend a deadline, preempt a handler, or recycle capacity before drain.
Existing V3 renewal/cancellation and cached replies remain outside this application
queue. Non-normal use without priority-enabled construction refuses explicitly.

Outbound executors offer the same constructor and `reserve_with_priority(&cx,
&node, input_len, wait_timeout, priority)`, plus `run_waiting_with_priority`.
Ordinary reserve/run_waiting select Normal on a priority-enabled executor.
Reservation delivery rechecks cancellation and deadline after notifying other
waiters: even a safe wake callback cannot turn an expired/cancelled claim into a
delivered reservation. The existing issued-reservation and drain rules still apply.

## The calling side: a transport with its own limits

Everything above limits the node that runs the work. A caller can also fill its
own memory: a slow worker keeps every call open, and each open call holds copies
of its input and its reply. `remote::AdmittedNativeRemoteRuntime` is the native
TLS transport with fixed limits on that side. It bounds, in total and for each
server, the calls in flight, the bytes they may hold and the callers that wait.

The sample below needs the `tls` feature of `asupersync`.

```rust
use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::distributed::remote_owned::{RemoteRunConfig, RemoteRunReport};
use asupersync::remote::{
    AdmittedNativeRemoteRuntime, ComputationName, NativeRemoteAdmissionError,
    NativeRemoteAdmissionLimits, NativeRemotePeerAdmissionLimits, NativeRemoteRoute,
    NativeRemoteRuntimeConfig, NodeId,
};
use asupersync::runtime::RuntimeHandle;
use std::time::Duration;

/// At most eight open calls to `worker`, and 32 callers that wait for a place.
fn bounded_transport(
    runtime: RuntimeHandle,
    this_node: NodeId,
    worker: NativeRemoteRoute,
) -> Result<AdmittedNativeRemoteRuntime, NativeRemoteAdmissionError> {
    // Every call is charged the same amount, whatever its size: room for all
    // copies of the largest frame that the route allows.
    let largest_frame = worker.client().config().wire_limits().max_frame_bytes();
    let one_call = 16 * (largest_frame + 4) + 256 * 1024;
    let for_worker = NativeRemotePeerAdmissionLimits {
        max_in_flight: 8,
        max_buffer_bytes: 8 * one_call,
        max_input_bytes: 16 * 1024,
    };
    AdmittedNativeRemoteRuntime::new(
        runtime,
        this_node,
        [(worker, for_worker)],
        NativeRemoteAdmissionLimits {
            max_routes: 1,
            max_in_flight: 8,
            max_buffer_bytes: 8 * one_call,
            max_waiters: 32,
            max_waiters_per_peer: 32,
        },
        NativeRemoteRuntimeConfig::new(),
    )
}

async fn encode_block(
    cx: &Cx,
    transport: &AdmittedNativeRemoteRuntime,
    worker: &NodeId,
    block: &[u8],
) -> Result<RemoteRunReport, Box<dyn std::error::Error>> {
    // Waits at most two seconds for a place. A waiting caller holds no copy of
    // the block.
    let place = transport
        .reserve(cx, worker, block.len(), Duration::from_secs(2))
        .await?;
    let report = place
        .run_owned(
            cx,
            &ComputationName::new("encode-block"),
            block,
            Duration::from_secs(10),
            RemoteRunConfig {
                timeout: Duration::from_secs(30),
                child: ChildRegionSpec::inherit(),
            },
        )
        .await?;
    if !report.is_success() {
        return Err(format!("the remote run did not succeed: {report:?}").into());
    }
    Ok(report)
}
```

- **Refusals come before the network.** `reserve` fails when the queue is full,
  when the wait is over or when the input is larger than the limit. `try_reserve`
  never waits. Neither opens a connection.
- **A place stays taken until the call is really over.** Cancelling a call or
  dropping its handle asks the worker to stop. The place is free again once the
  transport has let go of the buffers. A result that nobody has read keeps its
  place too.
- **Cancellation and lease renewal need no place,** so a full transport can still
  stop its calls.
- **A limit belongs to a certificate, not to a name.** Every route needs exactly
  one pinned server key. Two names for the same key share one limit and must state
  the same numbers. To change a key, build a new transport and `close` the old one.
- **The context needs no `RemoteCap`,** because the transport knows its routes. A
  context whose right to remote effects was taken away is still refused.
- **It is separate from `NativeRemoteRuntime`.** Calls through that type neither
  count here nor are they limited.
- **The byte limit is not a limit on the memory of the process.** It leaves out
  the buffers of the TLS library and the sockets, the allocator, and results that
  the caller has taken.

`new_prioritized` adds the priority classes described above. `spawn_owned` starts
a call and returns a handle. `commit` publishes a call that the caller joins and
closes itself. `usage` and `peer_usage` show what is taken.

## Limits and validation

This is execution admission AFTER TLS/framing/idempotency dispatch, not protection
against all unauthenticated resource use. Keep the listener's connection, frame,
handshake, first-frame and retained-record bounds. Charges exclude prior input
copies, serialization expansion, outputs, TLS buffers, and application memory.
There is no output-byte reservation or global cross-process fairness claim.
Existing unwrapped registry handlers bypass the handler gate. The listener-wide
peer limit, when enabled, still applies to them.

The focused tests drive real local runtime tasks through public registry dispatch.
The native tests use actual V3 mTLS sessions without the outbound executor. They
witness a parked handler before renewal/cancellation, withhold its cleanup, and
require same-peer refusal, another peer's progress, and no slot reuse until drain.
Other cases cover independent byte/peer refusals and retained-idempotency replay.
The queue tests additionally witness actual queued count/bytes before cancellation,
disconnect, deadline or active-handler retirement; queued input must not execute
early, overflow must refuse, and another authenticated peer must progress.
Priority tests drive actual mTLS sessions to queued ownership, then require the
exact factory order across mixed existing/priority registrations. A newly arriving
Urgent must not bypass an older promoted Background. Urgent overflow and unknown
peers refuse before factories; queued urgent cancellation/disconnect and renewal
must progress without displacing the active handler or consuming extra credit.
Logical test identities share a fixture certificate; this is not a production
PKI-separation claim. Tests are authored until these commands execute:

```sh
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --lib distributed::remote_owned::admission::
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features tls,test-internals --test remote_service_admission_native -- --nocapture
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features tls,test-internals --test remote_queue_native -- --nocapture
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features tls,test-internals --test remote_priority_native -- --nocapture
RCH_REQUIRE_REMOTE=1 rch exec -- env CARGO_TARGET_DIR=/tmp/rch-asupersync-peer-exchanges cargo test -p asupersync --features remote-service,test-internals --test remote_transport_lifecycle_contract configured_remote_service_ -- --nocapture
```
