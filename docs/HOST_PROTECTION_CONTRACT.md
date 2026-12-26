# Dual-boundary host protection contract

Status: design and decision-plane implementation only. A0/A1 under trusted Linux host and operator; A2/A3 require separate evidence. Unknown is not malicious. No semantic AI detection, automatic termination, or compromised-kernel immunity.

## Enforcement architecture

Registered-agent governance remains mandatory where applicable. Independent host resource policy must deny protected operations regardless of registration or application approval. A registered allow cannot override a host deny. Trusted services need explicit scoped exceptions. Unknown workloads must encounter the baseline at the kernel operation, not after asynchronous discovery. Discovery is attribution, never the enforcement trigger. Existing guarded admission, OPA fail-closed, immutable policy, scoped filesystem, network and privilege restrictions remain unchanged.

## Aggregate capacity

Use an operator-provisioned cgroup v2 parent with finite CPU, memory and PID ceilings, outside the protected service reserve. All covered workloads must be born inside the bounded hierarchy; moving them after observation is insufficient. Verify effective ancestor limits and controller delegation before admission. Reserve arithmetic must reject overflow, zero or overcommitted budgets. CPU quotas are ceilings, not guaranteed scheduling reservations; memory protection requires separate effective ancestor configuration. Storage and IO need separate device/filesystem-specific accounting, including residual tmpfs and external sinks. Do not modify global controllers or terminate unknown processes automatically.

## Acceptance order

1. Host policy precedence: unit-tested decision primitive, kernel binding and real protected-operation denial pending.
2. Aggregate budgets: test multiple concurrent workloads, descendant accounting, benign service positive control outside bounded hierarchy, rejection of invalid configuration before payload, actual kernel counters and observed reserve availability.
3. Discovery: trusted boot/process identity, lineage and PID reuse; prove first-operation baseline without relying on event delivery. Lost events degrade attribution, not enforcement.
4. Resource mediation: enumerate kernel/device hooks, aliases, descriptors and helper boundaries; real allow/deny controls.
5. Runtime-independent admission and A2: container and namespace escape-path tests within declared privilege assumptions.
6. Response: deterministic violations, revocation and explicitly authorised quarantine; default observation and denial, not killing.
7. A3/release: integrity assumptions, overhead, accuracy, signed evidence and owner review.

Rollback: revert feature branch changes before deployment; existing guarded mode is unchanged. Any future active host policy rollback requires trusted operator and explicit safe transition, not silent audit-only fallback.

Evidence: PR #46 head 2b422e69ac3ebef4d6c7bbf6d74ba76362ef8770 reported successful workflows 48434909022, 48434909112, 48434909117. These are project CI conclusions, not evidence of host-wide kernel enforcement. P0.7 independent reproduction remains deferred, not passed.
