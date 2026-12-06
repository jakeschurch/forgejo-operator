## What and why


## How verified

<!-- tests run, envtest, live evidence -->

## Lint gate output

```
<paste golangci-lint-custom run --new-from-rev=origin/main ./... output>
```

## Controller checklist

Skip if no controller, mapper, CRD or RBAC change. See [docs/controller-design-standard.md](../docs/controller-design-standard.md) and the long form [docs/kubebuilder-best-practices.md](../docs/kubebuilder-best-practices.md).

- [ ] Ownership and fencing checked right after Get; no requeue path skips it
- [ ] No `Requeue: true`; no error returned with `RequeueAfter`; no swallowed error that changes state
- [ ] Waits use watches or `source.Channel`; any poll is on an external system and jittered
- [ ] Mappers keyed or indexed, errors logged, old and new both enqueued
- [ ] Own status writes don't self-trigger; predicates don't drop needed events
- [ ] Cache scoped; no new cluster-wide informer; leader-only work on a leader-elected manager
- [ ] Conditions with observedGeneration; status bounded; no-op writes skipped
- [ ] CRD generated from markers, CI diff clean; RBAC from markers, least privilege
- [ ] Patch, not Update; status via the subresource; optimistic lock when lists are rewritten
- [ ] Every wait bounded: ctx + timeout on external calls, no `context.Background()` in reconcile
- [ ] envtest covers the new finalizer/status/conflict path; reconcile idempotency tested
- [ ] Lint gate on changed code passes (`.golangci.yml`, `--new-from-rev=origin/main`)
