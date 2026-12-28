# Runtime-owned membership leases

`distributed::membership::owned::OwnedMembershipController` is an opt-in bridge
from authenticated membership decisions to checked runtime lease obligations.
The existing metadata controller, SWIM view, legacy lease manager, and their
service registration remain unchanged.

Construct the controller with the same independently provisioned authority,
epoch, member floors and limits as `MembershipLeaseController`, plus an explicit
`TimerDriverHandle`. This does not acquire routes, TLS credentials, runtime task
identity or an obligation. Signed authority decisions must still pass both the
configured peer identity check and the independent membership MAC.

## Own the lease in the task that admitted it

`try_grant(&cx, &node, incarnation, duration)` first reserves bounded local
admission, then registers a checked `ObligationKind::Lease` through that task's
runtime gateway. The second policy check closes concurrent revocation/closure
races during runtime admission. A missing gateway refuses rather than returning
an untracked guard. Runtime and membership quotas are independent; unsuccessful
runtime admission does not consume the lifetime successful-grant allowance.

The returned `OwnedMembershipLease` is non-cloneable. `release(self)` requires the
real checked commit to win. Drop posts an explicit abort. Dead/Left, replacement
by a newer incarnation, expiry and controller closure abort the affected tokens.
The runtime's existing mailbox projects these operations into its obligation
arena and trace; publication of a checked terminal is not immediate application
of every arena/diagnostic update. No arena IDs are derived from tickets.

Keep the guard within its admitting task. Merely moving it to another task is
NOT a checked runtime handoff. Completing the holder while another task retains
its guard can still be reported as a leak by the runtime. There is no automatic
holder transfer, saga execution, remote cancellation, or compensation in this API.
Normal Rust ownership cannot make a deliberately forgotten owner safe.

The lifetime `max_lease_ids` bound includes successful grants plus simultaneous
pending registrations, not just currently active guards. Controller-local IDs
never wrap or reuse, including rejected attempts. Guards retain their own runtime
token; cloning a controller does not duplicate obligations. The explicitly
supplied controller timer is the clock for all its guards.

## Timers and cancellation

Drive `controller.run(&cx).await` in a task owned by the application, or call
`expire()` at owner-controlled deadlines. The library never spawns a detached
expiry loop. Only one driver can run; dropping or cancelling that driver closes
admission and aborts outstanding local leases. `close()` also wakes an idle
driver. With no driver and no explicit `expire()` calls, time passing alone does
not publish expiry; renew/release still reject their own overdue guards.

The driver waits on actual timer readiness, its owning context's cancellation,
and a predicate-aware notification when the earliest deadline changes. Adding an
earlier deadline, shortening/lengthening one through renewal, or closing an
empty controller cannot fall through a check-then-register lost-wakeup window.
`ended().await` uses the same predicate-aware primitive. Deadline ties expire.
Suspicion pauses new grants but permits renewal of existing unexpired ones.

Checked terminals are chosen BEFORE a terminal local status can be observed.
This prevents a holder awakened by revocation from completing with an unresolved
reservation. All selected terminal posts precede notification; gateway and waiter
callbacks run outside controller locks. Notification fanout attempts the remaining
callbacks even when one panics, then resumes the first panic. It does not suppress
ordinary application panics or prove termination of blocking callbacks.

## Existing authenticated transport

Use `service::register_owned_membership_service(&mut registry, controller.clone())`
instead of `register_membership_service` in a registry. Both use the existing V1
computation name and request/response schema. Provision the usual certificate-bound
peer admission policy; the existing `submit_membership_update` client is unchanged.
The handler refuses a contended controller rather than blocking on its policy
lock. A successful echo means the exact decision was accepted and local terminal
posts issued, not that remote work stopped, compensation ran, or all runtime
projection/drain work completed. The handler does not start the expiry driver.

Native test `membership_owned_native` waits until a holder's `ended()` future has
actually returned Pending AND diagnostics show its real reserved Lease obligation
before delivering a signed Dead statement through the mTLS service. The owner must
wake with `Revoked`, reject clean release, and finish without parent cancellation
or a leaked obligation. Separate tests cover real timer expiry and external driver
drop. Tests cover current-thread and multi-thread native runtimes where specified.
They are authored until executed, not native success or performance receipts.

```sh
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --lib distributed::membership::owned::
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features tls,test-internals --test membership_owned_native -- --nocapture
```

This does not persist authority freshness or discover the newest incarnation after
restart. Restore independently trusted epoch/floors as for the metadata controller.
A local lease invalidation is not a remote-work quiescence certificate.

## Execute protected work, not just a lease guard

`OwnedMembershipController::run_scoped` joins the guard to real task/subtree
ownership. Its report types are in `distributed::membership::owned::work`.
Pass the admitting task's `&Cx`, node and exact incarnation, a finite lease
duration, `ChildRegionSpec`, and a `Send + 'static` factory receiving a child Cx:

```rust
use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::distributed::membership::owned::OwnedMembershipController;
use asupersync::remote::NodeId;
use std::time::Duration;

async fn count_under_lease(
    cx: &Cx,
    controller: &OwnedMembershipController,
    node: &NodeId,
    incarnation: u64,
) -> Result<u64, Box<dyn std::error::Error>> {
    let report = controller
        .run_scoped(
            cx,
            node,
            incarnation,
            Duration::from_secs(30),
            ChildRegionSpec::inherit(),
            move |child_cx| async move {
                // Perform the actual work; spawn descendants through child_cx.
                let mut counted = 0_u64;
                while counted < 1000 && child_cx.checkpoint().is_ok() {
                    counted += 1;
                }
                counted
            },
        )
        .await?;
    if !report.is_success() {
        // Inspect trigger, task, close, and lease independently. In particular,
        // a returned cleanup value after revocation is NOT authorized work success.
        return Err(format!("the leased work did not succeed: {report:?}").into());
    }
    // Also check the value itself when it can represent an application error.
    Ok(report.task?)
}
```

The lease is admitted in the calling task and stays there until this operation
finishes. A distinct child region inherits the parent capability and scheduler
budgets and can only tighten them; the body runs as an admitted task in that child.
The factory is rechecked at its first task poll, covering delayed task admission.
Do not route descendants through a separately captured parent context and then
claim they belong to this subtree. The runner does not grant new authority.

The lease duration begins before region admission and is fixed for this call.
The runner waits on body completion, owned cancellation, lease invalidation and
its own timer. No external expiry driver is required for this call, and no
background renewal or retry is created. A due lease wins a tie with an observed
ready body. Cancellation remains cooperative: synchronous factory/poll work is
not preempted between two instructions by a later membership event.

After body completion OR a stop condition, the child is closed through the
existing runtime close protocol: cancel remaining descendants, drain them and
run finalizers. A body value cannot skip this step. The resulting report retains
body cancellation/panic/value, stop cause, aggregate child outcome, separate
cleanup outcome, and lease settlement. A close error is not a quiescence receipt.
`is_success()` requires a completed body, successful child/cleanup outcomes and
an accepted checked lease commit. It does not interpret arbitrary T as an
application-level result. A body or descendant panic is not hidden by revocation.
Only `Released` certifies that checked commit won; other lease statuses describe
local retirement, not whether abort beat an independent runtime terminal decision.

Validity is checked again after drain and during lease release. Revocation or
expiry while a blocking descendant drains therefore prevents a late clean commit,
even if the body already returned a value. Parent cancellation is observed but
not generated by membership retirement. Outer ordinary-spawn cancellation/result
attribution is unchanged: an application returning a typed cleanup result from a
cancelled holder still uses its normal cancellation-acknowledgement protocol.

Dropping or unwinding the runner requests child close and aborts its lease, but
returns no synchronous drain receipt. The runtime still owns the subtree; keep
polling the runner to receive its actual close result. A stuck synchronous poll
or blocking worker can delay drain. Closing a local TCP owner does not roll back
bytes or guarantee arbitrary remote-process quiescence or compensation.

Start blocking work in the child with `Cx::spawn_blocking_drained`, so that the
drain waits for the closure. `Cx::spawn_blocking` ties only the task around it to
the region: such a closure can still be running when the report arrives.

The `membership_scoped_native` tests register an actual protected computation
alongside the existing membership control handler. After a real TCP read parks
and the native runtime projects the checked Lease, a separately authenticated
control request first fails MAC validation, then revokes the work. The work RPC
must return an explicit retirement response only after child drain and socket
owner destruction; the independent TCP peer must observe connection close.
Other native tests hold a blocking descendant through cancellation and revoke
during drain, and retain a descendant panic instead of accepting a returned body.
These are authored tests, not native execution or performance receipts.

```sh
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --lib distributed::membership::owned::work::
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -p asupersync --features tls,test-internals --test membership_scoped_native -- --nocapture
```
