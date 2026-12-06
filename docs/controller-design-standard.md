# Controller design standard (forgejo-operator)

Every new or changed controller, mapper or CRD must follow this.
Reviews check against it. It condenses kubebuilder/controller-runtime v0.23 best practices; the long
form with rationale and examples is [kubebuilder-best-practices.md](kubebuilder-best-practices.md).
Rules marked **(audit)** were broken in the sibling foundrybox codebase on
2026-12-05 or in this repo on 2026-12-06
([audit](audits/controller-audit-2026-12-06-full.md)); check them first.
Intended resource behaviour (adoption, deletion policy, provider opt-in) is
defined in [api-contract.md](api-contract.md); this standard covers how
controllers implement it.

## Reconcile

- **Level-triggered and idempotent.** Never branch on the event type. Two passes in a row must make no extra writes. Children get deterministic names.
- **One Kind per controller.** Split it when a second Kind has its own lifecycle. A file over about 800 lines is a smell. **(audit)**
- **Ownership and fencing first.** On a shared or reassignable object, check that this instance owns it right after the Get, before any side effect. A requeue bypasses watch predicates. **(audit)**
- **Write order across subresources.** When two writes must both land, order them so a failure between them leaves a state the next pass can recover. Never leave a state that no branch revisits. **(audit)**
- **Bound every wait:**
    - external calls take `ctx` plus a per-call timeout;
    - no `context.Background()` inside reconcile;
    - no mutex held across network I/O;
    - deletion and finalizer waits are bounded and surfaced in a condition. **(audit)**
- **No unbounded per-key loops.** A deterministic failure must stop: use a terminal condition, a failure memo or an attempt cap. **(audit)**

## Return semantics

- **Transient failure:** `return ctrl.Result{}, err`, so the work queue backs off.
- **Permanent bad input:** set a condition and return `nil`.
- **Time or an external system:** `RequeueAfter` with jitter.
- **Never** return `Requeue: true` (deprecated) or an error together with `RequeueAfter` (the error wins). **(audit)**
- **Never swallow errors into a "success" that changes state,** such as an empty demand set, a `skipped` latch, or a dropped event. **(audit)**

## Watches, mappers, predicates, caching

- **Watch, don't poll.** If the thing you wait on is a Kubernetes object or an in-process signal, use `Owns`, `Watches` or `source.Channel`. Poll only external systems that have no events, with a long jittered backstop. **(audit)**
- **Mappers** do keyed Gets or **indexed** Lists, never a full List. They log errors instead of returning `nil`. On update they enqueue for **both** the old and new object. **(audit)**
- **Predicates:**
    - Your own status writes must not re-trigger you. Use `GenerationChanged`/`AnnotationChanged`/`LabelChanged` or a condition predicate.
    - A Ready-edge-only predicate misses label and annotation changes the reconcile needs.
    - Predicates are filters: the reconcile must still be correct without them. **(audit)**
- **Field indexes** are registered before the manager starts, on the manager whose client queries them. Extractors check type assertions.
- **Cache scope:**
    - every manager sets `Cache.DefaultNamespaces`/`ByObject` and strips managed fields;
    - no cluster-wide Pod/Node/Secret informer started by a stray cached Get, which matters most in per-node and per-agent managers;
    - use `APIReader` for rare fresh reads only;
    - a `Watches` target must be in the cache's namespaces, and startup fails or logs if it isn't. **(audit)**
- **Leader-only work** runs only on a leader-elected manager. That includes GC sweeps, singletons and metric aggregation. **(audit)**
- **Shared mutable state** on the reconciler struct is guarded by a mutex or atomic, even at concurrency 1.

## Status, conditions, writes

- **Conditions:** `[]metav1.Condition` with `+listType=map` and `+listMapKey=type`, set via `meta.SetStatusCondition`, each with `ObservedGeneration`. Also set `status.observedGeneration`. Spec edits after Ready must re-converge; otherwise make the spec immutable with CEL. **(audit)**
- **Write discipline:**
    - status goes through the status subresource only;
    - patch rather than update;
    - `MergeFromWithOptimisticLock` when lists are rewritten;
    - skip no-op writes;
    - one status write per pass, deferred so errors are recorded.
- **Status is observation only:**
    - never read desired state from it;
    - never use it as a database;
    - bound every list (`maxItems`);
    - store no large blobs, such as large lists or logs (etcd's 1.5 MiB limit). **(audit)**
- **The controller doesn't write its own spec.**

## Ownership and cleanup

- **In-cluster children in the same namespace:** `SetControllerReference` plus `Owns()`.
- **Cross-namespace children or external state:** a finalizer, added before the side effect and removed only after an idempotent cleanup succeeds. Owner references never cross namespaces.
- **RBAC:** grant `<kind>/finalizers` when owner references set `blockOwnerDeletion`.

## CRDs and RBAC

- **CRDs are generated** by controller-gen from `+kubebuilder` markers, and CI diffs them. No hand edits; a hand-edited CRD silently pruned live fields. **(audit)**
- **CRDs ship with** `helm.sh/resource-policy: keep` (or the equivalent for how this chart deploys them; the chart ships CRDs from `crds/`, which Helm never deletes) and Argo `Prune=false,Delete=false`, so an uninstall or prune never deletes every custom resource. **(audit)**
- **Validation** lives in the schema: enums, min/max, maxLength, patterns, CEL cross-field rules and immutability. 
- **Scope matches use.** A resource consumed cluster-wide or keyed without its namespace is cluster-scoped.
- **RBAC comes from `+kubebuilder:rbac` markers,** with least privilege per ServiceAccount. No `/status` write the controller doesn't use, and no cluster-wide exec or secret write.

## Operability

- **Gated flags must speak.** Log the resolved effective config at startup with its consequences. Default to the correct path. Validate incoherent combinations. No hardcoded values masquerading as config.
- **Logging:** `log.FromContext(ctx)` with key/value pairs; no `fmt.Print` and no `panic` in production.
- **Metrics:** label values bounded, and per-object series deleted with the object.
- **Tests:**
    - envtest for schema/CEL, status subresource, conflicts and finalizer flow;
    - the fake client only for unit-level tests;
    - `Eventually` instead of sleeps;
    - test reconcile idempotency and the delete path explicitly.

## CI gates

Every PR runs these; a red gate blocks merge.

- **Generated code and CRDs:** regenerate (controller-gen `object`, CRDs into `config/crd/bases` and the chart `crds/` copy via `make generate`, RBAC from markers) and fail on `git diff --exit-code`.
- **Lint gate:** `golangci-lint-custom run --new-from-rev=origin/main ./...` with the repo `.golangci.yml` (build the binary with `golangci-lint custom` from `.custom-gcl.yml`). New code is clean; old findings are fixed when touched.
- **Dead code:** `deadcode` on the binaries' entry points; a new unreachable function fails.
- **Tests:** `go test ./...` including envtest suites (`setup-envtest` pinned to the controller-runtime Kubernetes minor).

## Known gaps (audit, 2026-12-06)

See [audits/controller-audit-2026-12-06-full.md](audits/controller-audit-2026-12-06-full.md)
for findings with evidence. Structural gaps that remain after its fixes:

- RBAC has no `+kubebuilder:rbac` markers; the chart role is hand-written.
- Eleven kinds share one generic reconciler (`internal/controller/managed.go`).
- Finalizers and status are written with `Update`, not `Patch`.
- envtest covers schema and CEL rules and the GPG controller; other controllers use the fake client.
