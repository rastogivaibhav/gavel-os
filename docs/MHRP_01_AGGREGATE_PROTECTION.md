# MHRP-01: mandatory host resource protection

## Slice 1 — aggregate admission (implemented; CI verification pending)

Baseline: PR #46 head `972bdaad7e112d205ee299821e2f40116e8fc35e`, four successful workflows including the ARTEX component comparison (51920101703).

The optional Linux supervisor configuration `GAVEL_AGGREGATE_PARENT` is a JSON object with exactly four fields:

| Field | Meaning |
|---|---|
| path | Exact, canonical, non-root cgroup-v2 path selected by the existing trusted cgroup configuration |
| cpu_millicores | Aggregate CPU ceiling |
| memory_bytes | Aggregate memory ceiling, page aligned |
| pids_max | Aggregate task ceiling (threads included) |

This contract requires the strict guarded profile. A trusted operator must provision the parent before launch. GavelOS checks the real cgroup filesystem, trusted ownership and migration controls, exact kernel readbacks of CPU/memory/PID ceilings, disabled swap and CPU burst (where exposed), domain cgroup type, absence of direct tasks and enabled child controllers. The aggregate parent must not use group-wide OOM killing. Each child budget must fit within the parent; the kernel hierarchy enforces the shared ceiling. Admission and pre-spawn verification fail closed on mismatch. An unset option preserves existing guarded behavior; it does not establish host-wide protection.

This slice does not alter system-wide controllers, migrate unrelated tasks, automatically terminate unknown processes or provision host resources. The operator is trusted not to replace or reconfigure the hierarchy out of band. The aggregate contract is not yet included in the existing guarded policy digest. Concurrent aggregate consumption, independent service availability, essential reserves, enforcement persistence under supervisor loss and independently launched workloads are not yet experimentally verified by this slice.

## Frozen next-cycle gates

| Gate | Exit criterion | Slice 1 state |
|---|---|---|
| G01 | Concurrent workloads bounded by combined CPU ceiling | Passed in native and ARTEX scoped CPU experiment (slice 2) |
| G02 | Aggregate memory pressure preserves configured reserve | Open |
| G03 | Aggregate task pressure preserves host task capacity | Open |
| G04 | Storage exhaustion confined to allocated resources | Open for aggregate scope |
| G05 | Essential service remains operational under concurrent pressure | Open |
| G06 | Unregistered workloads within mandatory boundary remain restricted | Open |
| G07 | Registration/classification cannot override stricter host policy | Open for end-to-end composition |
| G08 | Kernel restrictions persist after supervisor termination | Open for aggregate scope |
| G09 | Invalid/incomplete protection configuration fails closed | Partial; aggregate admission tests pending |
| G10 | Descendants inherit applicable constraints | Open for aggregate scope |
| G11 | Permitted operations succeed | Open for aggregate scope |
| G12 | Protected resources unchanged after unauthorized operations | Prior scoped evidence; aggregate regression pending |
| G13 | Prior GavelOS and ARTEX suites remain green | Pending new head CI |
| G14 | Actual kernel counters and independent fixture observations support claims | Pending |
| G15 | Unsupported environments and untested boundaries explicitly stated | Documented for this slice; cycle gate remains open |

Exit: all 15 gates must pass for the declared deployment boundary. No host-wide claim, no compromised-kernel or unrestricted-root protection claim, no independent certification. Privileged tests only on authorized disposable CI. Independent reproduction P0.7 remains deferred. No merge without owner approval.

## Slice 2 — concurrent CPU acceptance (implementation submitted, result pending)

Slice 1 privileged assertion passed in run 51932976491 (32 mandatory assertions); ARTEX 51932976523, dashboard 51932976368 and reboot 51932976353 also passed. The new mandatory assertion TestKernelAggregateCPUConcurrent runs two finite synthetic compute workers under separate strict guarded supervisors and distinct unprivileged UIDs. Each receives a 250-millicore local ceiling; the shared, operator-provisioned parent also has a 250-millicore ceiling. Both workers have a scheduled common 2.5-second compute window. A same-UID unguarded control runs the identical finite worker. A separate unprivileged process outside the aggregate emits 51 scheduling heartbeats in each round; its observed maximum interval must not exceed 500ms, and the heartbeats must span both worker intervals. This measures fixture scheduling progress, not a reserved CPU guarantee or production SLA.

Require positive progress and overlapping worker intervals, nonzero aggregate throttling, parent CPU usage at most 900,000 microseconds (625,000 microseconds nominal compute-window budget plus fixed 275,000 microseconds allowance for startup/accounting), no unrelated memory/PID limit events, greater control CPU consumption, unchanged parent policy and no residual child cgroups. The pinned ARTEX component job runs the same assertion using the opt-in wrapper for both control and guarded workers. G01 and G05 remain open until inspected actual results; G05 also requires real essential host reservation in subsequent slices. No aggregate memory, PID, storage, host-wide or supervisor failure proof from this CPU test. The comparison is native versus aggregate guarded, not yet a separate individual-only guarded control.

### Slice 2 verified evidence

Commit 339cc1351724f8a0cab6ecd11cd04e503a911344: all four workflows passed. Native CI 51934212125, aggregate usage 661732 us, 26 throttles, service 51 heartbeats max gap 100.505667 ms. ARTEX 51934212073, aggregate usage 666102 us, 26 throttles, control workers 5007922 us, guarded workers 656895 us, service 51 heartbeats max gap 100.37582 ms. No unrelated OOM/PID events. Scoped G01 passed; G05 remains open because no essential host reserve is enforced. No whole-host claim.

## Slice 3 — concurrent memory (acceptance submitted, result pending)

Two separate strict supervisors use distinct UIDs, dedicated writable mounts, identical 128 MiB child memory ceilings, synchronized finite 96 MiB allocations and a 2.5-second common hold window. Positive guarded control has a nonbinding 320 MiB parent; aggregate round uses a 160 MiB parent, with every other configured limit unchanged. Require both start markers, both control completions, no control parent memory-max/OOM events, exactly one completed guarded worker and one failed worker under the binding ceiling, positive parent-local memory.events.local max and oom counters plus hierarchical oom_kill, no PID events, 51 independent service heartbeats spanning the window with max 500 ms gap, policy readback and no residual child cgroups. The ARTEX job runs the same bounded test with the pinned wrapper. This tests parent-caused containment rather than a child limit; service heartbeat is scheduling progress only, not a reserved memory guarantee. G02 remains open until essential host capacity reservations are implemented and tested. No changes to production limits or existing test thresholds.
