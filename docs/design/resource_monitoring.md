# Resource Monitoring and Degradation Triggers

What the runtime measures about its process, when it calls that pressure, and what then
happens. The code is `src/runtime/resource_monitor.rs`.

## Sampling

Nothing is measured until something samples. That is either
`RuntimeBuilder::resource_sampling(interval)`, which starts one background thread, or the
application itself with `runtime.resource_monitor().process_current_state()`. There is one
cadence for all resources: the interval, at least 100 ms.

One cycle reads the probes, moves the level of each resource, and brings the effects of the
installed policies up to date with the levels.

| Resource | Measured on Linux | Against |
| --- | --- | --- |
| `Memory` | resident size of the process | the address-space limit (`RLIMIT_AS`), or else the memory of the host |
| `Memory` in a cgroup v2 | `memory.current` without `inactive_file` | `memory.max` |
| `FileDescriptors` | open descriptors of the process | the soft limit (`ulimit -n`) |
| `CpuLoad` | load average of the host over one minute | its online CPUs |
| `NetworkConnections` | sockets of the process | the soft descriptor limit |
| `Task`, `Custom` | nothing; the application calls `pressure().update_measurement` | the limits it passes |

For memory, the row that is closer to its limit counts. The limits of all parent cgroups are
read too. A process under `RLIMIT_AS` can fail to allocate before its resident size reaches
the limit, because address space that is reserved and never used counts there as well.

macOS and the BSDs report only the lifetime peak of the resident size, which is not current
usage, so memory is not measured there.

## Levels

A resource is at `None`, `Light`, `Moderate`, `Heavy` or `Emergency`:

| Resource | `Light` | `Moderate` | `Heavy` | Margin | Cooldown |
| --- | --- | --- | --- | --- | --- |
| `Memory` | 70 % | 80 % | 85 % | 5 % | 5 s |
| `FileDescriptors` | 75 % | 85 % | 90 % | 5 % | 2 s |
| `CpuLoad` | 80 % | 85 % | 95 % | 10 % | 3 s |
| `NetworkConnections` | 70 % | 80 % | 85 % | 5 % | 1 s |
| `Task` | 80 % | 90 % | 95 % | 5 % | 1 s |
| `Custom` (off unless registered) | 75 % | 85 % | 90 % | 5 % | 5 s |

`Emergency` begins at 95 % of the maximum for every resource, provided that `Heavy` is
reached. For `CpuLoad` and `Task` that leaves no room for `Heavy`.

Two rules keep a level from flapping:

- A level falls only when usage is below its threshold by the margin.
- A level holds for the cooldown after it was entered. `Emergency` is entered at once.

Measurements are not smoothed or averaged. `DegradationEngine::register_resource_type`
replaces the thresholds, the margin and the cooldown of a resource, and can turn it off.

## What pressure does

Sampling alone:

- `Cx::pressure()` reports the headroom of the worst resource.
- Child region creation refuses `Low` and `BestEffort` regions under pressure, and `Normal`
  ones at `Emergency`. It looks at the worst resource, which includes the load of the host.

Everything else needs a policy that the application installs with
`runtime.resource_monitor().engine().add_policy(…)`. None is installed by default. A policy
looks only at its own resource. It is in force while that resource is at or above the
policy's trigger level, and each cycle works this out anew, so an effect ends in the first
cycle that finds the level below the trigger.

| Action | Effect while in force |
| --- | --- |
| `RejectNewWork(p)`, `p` at `Normal` or above | `try_spawn` and `try_spawn_checked` return `SpawnError::RegionAtCapacity` with `limit` and `live` at 0. `spawn` and `block_on` cannot report a refusal and keep admitting, and so do tasks inside regions. |
| `CancelRegions(p)` | Every region of `BestEffort` priority is cancelled once, with `CancelKind::ResourceUnavailable` and everything inside it. No other region is ever cancelled. |
| `ReduceLimits { factor }` | The blocking pool starts no thread beyond `factor` times its maximum. Jobs wait in the queue, and get threads when the cap ends. |
| `PauseRegions(p)`, `Custom { .. }` | None. The runtime cannot pause a region, and no callback can be registered. |

A cancelled region and a refused task do not come back by themselves; the application
decides what to retry.

`DegradationEngine::stats()` counts only what had an effect. `suggested_actions()` counts what
a policy asked for in vain: regions it wanted paused, regions above `BestEffort` it wanted
cancelled, custom actions, and policies that could change nothing.

## What does not exist

Bulkheads, load shedding, spectral health and the scheduler do not react to these levels, and
these levels do not react to them. There are no thresholds per region: a region's own limits
are its admission limits and its budget. No capability overrides a refusal; an application
that must get work in under pressure uses `spawn`, or a region of `High` or `Critical`
priority.
