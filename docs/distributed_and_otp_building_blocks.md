# Distributed and OTP Building Blocks

When to use each part, what it does not protect against, and one program that
runs. The types and their exact contracts are in the rustdoc of the modules
named here.

All parts are in the default build, except that remote calls and everything
else that goes over mutual TLS need the feature `tls`.

| You want to | Use | Works across |
|---|---|---|
| send a message to all members of a group | [process groups](#process-groups) | tasks of one process |
| let several handlers react to the same event | [event manager](#event-manager) | tasks of one process |
| start and stop supervised workers at run time | [dynamic supervision](#dynamic-supervision) | tasks of one process |
| find a service by name | [global names](#global-names) | nodes of a cluster |
| call a function in another process | [typed remote calls](#typed-remote-calls) | nodes of a cluster |
| see what a running program waits for | [runtime inspector](#runtime-inspector) | one process, readable over HTTP |

For a comparison with Erlang/OTP see [otp_comparison.md](otp_comparison.md); for
fixed supervision trees, monitors, links and local names see the Spork section
of [integration.md](integration.md).

## Process Groups

`spork::process_group::ManagedProcessGroup` keeps the members of a named group
and sends each broadcast to all of them. A member leaves when its task ends, even
after a panic. The report names every member and says whether it got the message.

What it does not do:

- The group exists in one process. A group with the same name on another node is
  another group.
- A broadcast is a sequence of deliveries, not an atomic multicast. If it is
  cancelled halfway, some members have the message.
- Delivered means that the message is in the member's mailbox, not that the
  member has handled it.

Example: [process_group_broadcast.rs](../examples/process_group_broadcast.rs)

```bash
cargo run --example process_group_broadcast
```

```text
delivered to 3 members
member 1 received "reload"
member 2 received "reload"
member 3 received "reload"
3 joined, none left behind
```

## Event Manager

`spork::event_manager::EventManager` runs every handler in its own supervised
task. `notify` returns when all mailboxes have taken the event, `sync_notify` when
all handlers have dealt with it. A handler that fails is restarted alone.

What it does not do:

- An event goes to all handlers or to none. When one mailbox is full, the sender
  waits or is refused; it cannot skip the slow handler.
- A restarted handler starts with fresh state. The event that made it fail is
  reported as `Failed` and is not delivered again.
- A handler must not wait for its own manager, for example with `sync_notify`.
  That can never finish.

Example: [event_manager_handlers.rs](../examples/event_manager_handlers.rs)

```bash
cargo run --example event_manager_handlers
```

```text
40: statistics (generation 1) Handled
40: fraud-check (generation 1) Handled
5000: statistics (generation 1) Handled
5000: fraud-check (generation 1) Failed
60: statistics (generation 1) Handled
60: fraud-check (generation 2) Handled
```

## Dynamic Supervision

A dynamic supervisor starts, stops and restarts workers while the program runs.
Choose by who submits the workers:

| Who submits | Use | Document |
|---|---|---|
| one task | `Cx::open_dynamic_supervisor` | [dynamic_supervision.md](dynamic_supervision.md) |
| many tasks, through a bounded mailbox | `Cx::spawn_dynamic_supervisor_mailbox` | [dynamic_supervisor_service.md](dynamic_supervisor_service.md) |

Two public types are called `DynamicSupervisorClient`. For new code take the one
in `cx::supervisor_service`, which belongs to the mailbox: every accepted start
has a receipt, and the workers stop with the last client. `cx::DynamicSupervisorClient`
belongs to the older `Cx::spawn_dynamic_supervisor_service`, which admits requests
by credit.

What it does not do:

- Every name has a supervision tree of its own. There is no `one_for_all` or
  `rest_for_one` between two names; put workers that depend on each other into one
  [fixed tree](named_supervision.md) and start that under one name.
- A successful start means that the worker was admitted, not that it is ready.
  Let the worker report that itself, as the example does.

Example: [dynamic_workers.rs](../examples/dynamic_workers.rs)

```bash
cargo run --example dynamic_workers
```

```text
import: 2 attempts, 1 restart
service: 1 attempt, 0 restarts
```

## Global Names

`distributed::global_names::GlobalNameRegistry` publishes the names of a node's
tasks to the other nodes. A name points to a computation that can be called there,
and it ends with its task.

What it does not do:

- There is no quorum. A lookup reports what this node knows. After a network
  partition two nodes can hold the same name, and both believe it.
- A lookup is not a reservation. The service can be gone when the call arrives, so
  every call must be able to fail.
- Names of a node that may be down stay visible, with a flag, until the membership
  declares the node dead.
- Only members of the cluster can publish names. The membership is separate and
  signed: see [authenticated_membership.md](authenticated_membership.md) and
  [owned_membership_leases.md](owned_membership_leases.md).

The example runs two nodes in one process and hands the catalog over directly.
Between processes, `distributed::global_names::native` sends it over mutual TLS.

Example: [global_names.rs](../examples/global_names.rs)

```bash
cargo run --example global_names
```

```text
west: "billing" is billing.run on east
east: "billing" ended with its task
west: "billing" is gone after the next catalog
```

## Typed Remote Calls

`remote::spawn_remote_typed` runs a named computation on another node. Both sides
share a type that fixes the name, the input and the output. If the types differ,
the call is refused before any of the application's code sees the data.

What it does not do:

- No code is sent. The other node runs only the computations it has registered,
  and only for the peers it has granted them to.
- A lost connection does not say whether the computation ran. Use
  [durable idempotency](remote_durable_idempotency.md) for a computation that must
  not run twice.
- One peer can fill a node with calls, and a slow node can fill its caller with
  open ones. Set limits on both sides:
  [inbound_remote_admission.md](inbound_remote_admission.md).

The example starts itself a second time, so the call goes from one process to
another over mutual TLS. It uses a certificate from the test fixtures; give every
real node its own.

Example: [typed_remote_add.rs](../examples/typed_remote_add.rs)

```bash
cargo run --example typed_remote_add --features tls
```

```text
caller: 20 + 22 = 42
caller: 18446744073709551615 + 1: the sum does not fit
worker: drained
```

## Runtime Inspector

`observability::TaskInspector` takes a snapshot of the tasks, the regions, the
obligations that nobody has settled yet, and which task waits for which. The debug
server (`web::debug::DebugServer`) serves the same snapshot as JSON at `/inspector`
and the state of the scheduler at `/scheduler`.

What it does not do:

- The debug server has no authentication and no TLS. It listens on 127.0.0.1; do
  not bind it to a public address.
- A snapshot is one moment. Taking one locks the runtime's tables for a short time,
  so do not poll it in a tight loop.
- The default profile leaves out descriptions and source locations. Choose
  `InspectorProfile::Full` in the program to include them; a request cannot.

Example: [runtime_inspector.rs](../examples/runtime_inspector.rs)

```bash
cargo run --example runtime_inspector
```

```text
directly: the worker holds a send_permit
over HTTP: the worker holds a send_permit
after the send: it holds nothing
```

## Parts Without an Example Here

- **Membership and failure detection:** [native_swim_driver.md](native_swim_driver.md)
  and [persistent_membership.md](persistent_membership.md). SWIM tells you that a
  node looks dead. It never grants a right.
- **Anti-entropy:** `distributed::anti_entropy` finds and repairs differences
  between the symbol batches that two nodes keep. It repairs symbols only, not
  sagas, snapshots or the data of your application.
- **Remote work with a lease:** [owned_remote_execution.md](owned_remote_execution.md)
  ties a remote computation to a region and a lease of the caller.
- **Session types:** [session_typed_channel.rs](../examples/session_typed_channel.rs)
  lets the compiler check the order of messages between two tasks.
