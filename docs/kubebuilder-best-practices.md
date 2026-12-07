# Kubebuilder Best Practices: Operators & Controllers

2026-12-05 · Jake Schurch


## Project layout and scaffolding

Let the scaffold and markers produce everything they can. Hand-edit only `api/`, `internal/controller/` and `cmd/main.go`.

- Use `kubebuilder init --domain <d> --repo <module>`, then `kubebuilder create api --group <g> --version v1alpha1 --kind <Kind>`. Add `--resource=false` for a controller over a built-in type.
- Treat the `PROJECT` file as the source of truth for resources and plugins. Commit it.
- Markers generate CRDs, RBAC and webhook config:
  - `make generate` runs controller-gen `object` (DeepCopy).
  - `make manifests` writes `config/crd`, `config/rbac` and `config/webhook`.
  - Never hand-edit the generated YAML. Fix the marker instead.
- Add a CI drift check: run `make generate manifests` and require a clean `git diff --exit-code`.
- Use `kubebuilder edit --multigroup=true` early if more than one API group is likely. Moving `api/<version>` to `api/<group>/<version>` later is painful.
- Pin the controller-runtime, controller-gen and envtest versions together. They track one Kubernetes minor.
- Scaffold upgrades: `kubebuilder alpha generate` regenerates the scaffold into a fresh tree, then you diff your code across.


## API and CRD design

The user owns spec, the controller owns status, and the API server does the validating. Push every rule you can into the schema, so bad objects are refused at admission and never reach Reconcile.

- **Spec vs status.** Spec is desired state, and only users and GitOps write it. Status is what the controller observed, and the controller must be able to rebuild it from the world. Never read desired state back out of status.
- **Required vs optional.** Mark every field `// +required` or `// +optional`. Use pointer plus `omitempty` for an optional field whose zero value is meaningful, such as `*bool` or `*int32`.
- **Types.** Use `int32` or `int64`, never `int`. Use `resource.Quantity` for sizes and `metav1.Duration` for durations. Avoid floats.
- **Validation markers:**
  - `+kubebuilder:validation:Enum=A;B`, plus `Minimum`/`Maximum`, `MinLength`/`MaxLength`, `Pattern` and `MaxItems`.
  - `+kubebuilder:default:=X` defaults the field in the schema.
  - `ExactlyOneOf` and `AtMostOneOf` cover union fields.
  - Every list and string gets a max, because CEL cost estimation needs bounds.
- **CEL rules** (`+kubebuilder:validation:XValidation`) do cross-field checks with no webhook. Examples:
  - `rule="self.min <= self.max"`.
  - Immutability: `rule="self == oldSelf",message="field is immutable"`.
  - `messageExpression`, `reason` and `fieldPath` make the errors precise.
- **Subresources.** Always use `// +kubebuilder:subresource:status`. Add `+kubebuilder:subresource:scale` when an HPA or `kubectl scale` should drive replicas.
- **Printer columns.** `+kubebuilder:printcolumn` for Ready, Age and the key spec fields. This makes `kubectl get` useful.
- **Versioning:**
  - Start at `v1alpha1`.
  - Every served version must round-trip through every other one without loss.
  - Mark exactly one version `+kubebuilder:storageversion`.
  - Use hub-and-spoke conversion: the storage version is the `Hub()`, and each other version implements `ConvertTo` and `ConvertFrom`.
  - Changing the storage version affects only objects written after the change. Run a storage migration before you drop the old version.
- **Names.** Kind is singular CamelCase. Conditions and reasons are PascalCase. Avoid a `phase` enum as the API. It is a deprecated pattern, so expose conditions and derive any phase from them.


## The reconcile loop

Reconcile works from levels, not edges. Each call reads the current world and pushes it one step toward spec, and running it twice must change nothing. The request carries only a namespace and name, never the event that triggered it.

```mermaid
flowchart LR
  G[Get object] --> F{Found?}
  F -- no --> S[Stop, no error]
  F -- yes --> D{Deleting?}
  D -- yes --> C[Clean up externals<br/>then drop finalizer]
  D -- no --> E[Ensure finalizer] --> V[Converge children] --> P[Patch status]
  C --> R
  P --> R["Return a Result<br/>error: requeue with backoff<br/>RequeueAfter: timed recheck<br/>empty: wait for the next event"]
```
*reconcile pass · 2 decisions, 3 ways to return*

A NotFound on Get means the object is already gone, so return no error. Deletion is the only branch that differs. Every other pass runs the same path.

- **One Kind per controller.** Split controllers when a second Kind needs its own lifecycle.
- **Idempotent writes:**
  - Use `controllerutil.CreateOrUpdate`/`CreateOrPatch`, or server-side apply with a fixed field owner.
  - Give children deterministic names (`<parent>-<role>`) so a retry never creates a duplicate.
- **Read from the cache, write to the API.** `client.Get`/`List` are served from the informer cache and may be stale. Optimistic locking (`resourceVersion`) catches conflicts.
- **On a conflict, return the error and let the next pass re-read.** Don't loop retrying inside Reconcile.
- **Choosing a return:**
  - **Transient failure:** `return ctrl.Result{}, err`. The workqueue backs off exponentially, 5 ms to about 16 min by default.
  - **Permanent bad input:** set a `Degraded` or `Ready=False` condition and return `nil`. Retrying won't help until the spec changes.
  - **Waiting on time or an external system:** use `ctrl.Result{RequeueAfter: d}`. Prefer a watch over polling whenever the thing you wait on is a Kubernetes object.
  - **Never** return a non-nil error together with `RequeueAfter`. The error wins and the delay is ignored.
  - `Requeue: true` with no delay is deprecated in recent controller-runtime. Use `RequeueAfter`.
- **Keep Reconcile short and bounded:**
  - Pass `ctx` to every call.
  - Put timeouts on external calls.
  - Long work goes to a Job or a child resource, with status tracking the progress.
- **Logging.** Use `log.FromContext(ctx)`, which already carries the request's name and namespace. Log key/value pairs: `log.Info("Created Deployment", "name", d.Name)`.


## Status and conditions

Status answers one question: has the controller acted on this generation, and what happened? Use `[]metav1.Condition` plus `observedGeneration`, written through the status subresource.

- **Conditions** use `metav1.Condition`, with `type`, `status`, `reason`, `message`, `observedGeneration` and `lastTransitionTime`.
  - Mark the field `// +listType=map` and `// +listMapKey=type`.
  - Set conditions with `meta.SetStatusCondition`. It bumps `lastTransitionTime` only when `status` actually flips.
- **Set conditions on the first visit**, even as `Unknown`, so clients never see an empty status.
- **Use a small set of standard types.** Make `Ready` (or `Available`) the summary condition. Add `Progressing` and `Degraded` as needed, all with consistent polarity.
- **Reasons** are PascalCase and machine-readable (`ImagePullFailed`). Free text goes in `message`.
- **observedGeneration:**
  - Set `status.observedGeneration` and each condition's `observedGeneration` to `metadata.generation` when you finish a pass.
  - Clients wait for `observedGeneration == generation` before trusting `Ready`. A lower value means the condition is stale.
- **Write status only through ****`r.Status().Patch`**** or ****`r.Status().Update`****.** A plain `Update` drops status changes, and a status write drops spec changes.
- **Prefer Patch over Update:**
  - Use `client.MergeFrom(base)` on a `DeepCopy` taken before you mutate.
  - Add `client.MergeFromWithOptimisticLock{}` when the patch rewrites a list wholesale.
  - Or use server-side apply on status with a field owner.
- **Skip no-op writes.** Compare before you patch. An unchanged status write still costs an API call and fires a watch event that requeues you.
- **Write status at the end of the pass, once.** Use a deferred patch so a mid-pass error still records the failing condition. Mutating spec and status separately in one pass invites conflicts.
- **Status is not a database.** Keep only observations. Anything the controller needs to *remember* goes in an annotation, a child object or an external store.


## Owned resources and cleanup

Owner references cover in-cluster children, and finalizers cover everything else. Use a finalizer only when deletion has to touch something garbage collection can't reach.

| Child lives in | Cleanup mechanism | Wiring |
|---|---|---|
| Same namespace as the parent (or the parent is cluster-scoped) | Owner reference and the garbage collector | `ctrl.SetControllerReference(parent, child, r.Scheme)` plus `.Owns(&Child{})` |
| Another namespace, a cluster-scoped object owned by a namespaced parent, or outside the cluster (cloud, DNS, control plane) | Finalizer | `controllerutil.AddFinalizer` plus a `DeletionTimestamp` branch |
| Not owned, but its changes matter (Secret, ConfigMap, Node) | Watch with a mapper | `.Watches(&T{}, handler.EnqueueRequestsFromMapFunc(fn))` |

- **Use a controller reference, not a plain owner reference.** `SetControllerReference` sets `controller: true` and `blockOwnerDeletion: true`, and refuses a second controller. `Owns()` maps child events back to the parent only through that reference.
- **Owner references cannot cross namespaces.** The garbage collector ignores them, and recent API servers also warn. Use labels plus a finalizer for cross-namespace children.
- **Finalizer protocol:**
  1. If `DeletionTimestamp` is zero and the finalizer is missing, add it and write. Return so the next pass works on fresh data.
  2. If `DeletionTimestamp` is set, run the cleanup. It must be idempotent and must tolerate "already gone".
  3. Only after cleanup succeeds, call `RemoveFinalizer` and write. On failure return the error, so the finalizer stays and the retry backs off.
- **Domain-qualified finalizer names** look like `example.com/cleanup`, one per concern. RBAC needs `<resource>/finalizers` with verb `update`.
- **Never block deletion forever.** Bound any wait on an external system, and surface it in a `Terminating` condition. Document a manual escape for stuck objects.
- **Server-side apply** (`client.Apply` with `client.FieldOwner("my-controller")` and `client.ForceOwnership`) beats read-modify-write for children:
  - It is declarative and idempotent.
  - It doesn't fight fields that other actors own, such as HPA replicas and injected sidecars.
  - Send only the fields you own, every time. A field you leave out gets removed.


## Watches, caching and performance

Every `Get`, `List` and `Watch` against a type starts a cluster-wide informer for it. Cache scope and predicates cut memory and API load more than any other tuning.

- **Predicates:**
  - `predicate.GenerationChangedPredicate{}` on `For()` skips status-only and metadata-only updates. That includes your own status writes, so it stops self-triggered requeue loops.
  - Combine it with `predicate.Or(GenerationChanged, AnnotationChanged)` when annotations drive behaviour.
  - Predicates are a *filter*. Reconcile must still be correct if every event gets through.
- **Field indexers** (`mgr.GetFieldIndexer().IndexField(ctx, &Child{}, key, fn)`) turn a "list children of X" into a cache lookup with `client.MatchingFields{key: x}`. Register them before the manager starts.
- **Scope the cache** in `cache.Options`:
  - `DefaultNamespaces` restricts it to the namespaces you need.
  - `ByObject` with label or field selectors keeps only your Pods or Secrets.
  - Use `DefaultTransform` / `cache.TransformStripManagedFields()` to drop `managedFields`.
- **Metadata-only watches.** `builder.OnlyMetadata` (`PartialObjectMetadata`) watches big objects like Secrets and ConfigMaps without caching their payloads.
- **Uncached reads.** Use `mgr.GetAPIReader()` for a one-off fresh read, such as a read straight after create or a rarely-read type. Don't use it in a hot path.
- **Concurrency.** `controller.Options{MaxConcurrentReconciles: N}` processes different keys in parallel, and the workqueue never runs the same key twice at once. Raise N only if Reconcile is I/O-bound and safe across keys.
- **Rate limiters.** The default limiter is per-item exponential backoff combined with an overall token bucket. Set `RateLimiter` explicitly if one failing object floods the queue or the API server.
- **Mappers** from `EnqueueRequestsFromMapFunc` should use an index or label lookup, not a full `List`. A Secret change that fans out to 10 000 parents is a hot loop.
- **Avoid mass requeues.** Don't requeue everything on a timer. Jitter periodic resyncs (`SyncPeriod`, 10 h by default) and leave them as a backstop only.


## Webhooks

Reach for schema markers and CEL first. A webhook is a live dependency in every write path for the Kind, so add one only for logic the schema can't express.

| Need | First choice | Use a webhook when |
|---|---|---|
| Defaults | `+kubebuilder:default` | The default depends on other fields or on cluster state |
| Field and cross-field validation | Markers and `XValidation` (CEL) | It needs a lookup, such as uniqueness across objects or a referenced Secret existing |
| Immutability | CEL `self == oldSelf` | Rarely |
| Policy on built-in types | `ValidatingAdmissionPolicy` (CEL, in-tree) | It needs external data |
| Version conversion | (none) | Always: conversion webhook, hub and spoke |

- **Scaffold** with `kubebuilder create webhook --defaulting --programmatic-validation` (and `--conversion`). Implement `CustomDefaulter` and `CustomValidator`, the current interfaces. The older `Defaulter` and `Validator` are deprecated.
- **Webhooks must be fast and side-effect free.** Admission can be retried, or rejected by a later webhook. Use `sideEffects: None`, and set `timeoutSeconds` low (2 to 5 s).
- **Choosing a ****`failurePolicy`****:**
  - `Fail` is correct for your own CRDs: no bypass.
  - On built-in types (Pods, Namespaces), `Fail` can brick the cluster when the operator is down.
  - Exclude system namespaces with a `namespaceSelector` or `objectSelector`.
- **Certificates.** Use cert-manager with a CA injector annotation, or controller-runtime's certwatcher for rotated files. Never ship a static self-signed cert.
- **Return field paths.** Use `field.ErrorList` with `field.NewPath("spec", "x")`, so `kubectl` points at the bad field.
- **Defaulting is not migration.** Defaulters run on writes only. Objects already in etcd keep old values until someone writes them.


## RBAC, security and operations

Generate RBAC from markers placed next to the code that needs it, grant the least verbs, and make the running operator explain itself through metrics, events and conditions.

- **RBAC markers** sit above `Reconcile`, for example `// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch`.
  - The core group is `groups=""`.
  - Grant `<kind>/status` and `<kind>/finalizers` separately.
  - `namespace=<ns>` produces a Role instead of a ClusterRole.
- **Least privilege:**
  - A watch needs `list` and `watch`.
  - Don't grant `delete` when garbage collection does the deleting.
  - Avoid `*` verbs and Secrets cluster-wide.
  - `resourceNames` can't restrict `create` or `list`.
- **Leader election** is on in production (`--leader-elect`), so one replica reconciles at a time. Webhooks and metrics serve from every replica. Use `LeaderElectionReleaseOnCancel` for faster handover on a clean shutdown.
- **Pod hardening:** run as non-root with a read-only root filesystem, drop all capabilities, and set `seccompProfile: RuntimeDefault`. The scaffold's `config/manager` already sets most of this.
- **Metrics:**
  - Serve them over HTTPS with authn/authz (`filters.WithAuthenticationAndAuthorization`). That is the scaffold default since kube-rbac-proxy was removed.
  - Built-in metrics include `controller_runtime_reconcile_total`, `..._errors_total` and `..._time_seconds`, and `workqueue_depth`.
  - Alert on errors and queue depth.
- **Events.** Use `mgr.GetEventRecorderFor("name")` for user-visible transitions on the object, such as `Normal Created` or `Warning Failed`. Events are best-effort, so don't drive logic from them.
- **Health probes.** `AddHealthzCheck` and `AddReadyzCheck`. Make readyz include the webhook server's `StartedChecker()`.
- **Graceful shutdown.** Honour `ctx` cancellation and set `GracefulShutdownTimeout`. Never `panic` and never `os.Exit` in reconcile code.
- **Startup config logging.** At startup, log the resolved flags and what each one disables. A gated feature should never be silently off.


## Testing

Use three layers. Pure functions get unit tests. Reconcile runs against a real API server in envtest. A short kind-based e2e covers the wiring that envtest can't run.

| Layer | Tool | Covers | Blind spots |
|---|---|---|---|
| Unit | `go test`, table tests | Desired-state builders, condition logic, mappers | Anything involving the API server |
| Integration | envtest (real kube-apiserver and etcd) | CRD schema and CEL, RBAC-free reconcile, status subresource, conflicts, webhooks | No kubelet, scheduler or garbage collector; Pods never run, children are never collected |
| End to end | kind with `make test-e2e` | Image, manifests, RBAC, webhook certs, metrics | Slow, so keep a few happy paths |

- **envtest setup:**
  - Point `envtest.Environment{CRDDirectoryPaths: ["config/crd/bases"], ErrorIfCRDPathMissing: true}` at the generated CRDs.
  - Get binaries with `setup-envtest use <k8s-minor>`, or set `KUBEBUILDER_ASSETS`.
- **Assert eventual state, not timing.** Use `Eventually(func(g Gomega) {...}).Should(Succeed())` around Gets. Never `time.Sleep`.
- **Garbage collection doesn't run in envtest.** Assert the `OwnerReferences` on children, not their deletion. Namespaces stay `Terminating`, so use a unique namespace per test.
- **Call the reconciler directly for focused tests.** `r.Reconcile(ctx, req)` is deterministic. Run the full manager for watch-wiring tests.
- **The fake client** (`fake.NewClientBuilder().WithStatusSubresource(&T{})`) is fast but skips schema and CEL validation, admission and field selectors without an index. Use it for unit-ish tests only, never to prove the API contract.
- **Test idempotency explicitly.** Reconcile twice and assert the second pass makes no writes.
- **Test the delete path** too: the finalizer is added, cleanup runs once, then the finalizer is removed.


## Anti-patterns, and where forgejo-operator stands

forgejo-operator (controller-runtime v0.24.0, k8s libraries v0.36.0) generates CRDs
from markers with a CI drift gate and uses status conditions with observedGeneration.
Its gaps are listed with evidence in
[audits/controller-audit-2026-12-06-full.md](audits/controller-audit-2026-12-06-full.md):
hand-written RBAC, one generic reconciler for eleven kinds, finalizers that need the
provider, and envtest only for the GPG controller.

**Anti-patterns to avoid:**

- Branching on event type (create, update or delete) instead of diffing desired state against actual state.
- Reading desired state from `status`, or keeping controller memory there.
- Writing status with `Update` on the main resource, or writing it unconditionally on every pass.
- Returning an error together with `RequeueAfter`, or retrying conflicts in a loop inside Reconcile.
- Short fixed `RequeueAfter` polls standing in for a watch you could add.
- Cross-namespace owner references.
- A finalizer with no bounded cleanup.
- Uncached `APIReader` calls or full `List` calls in hot paths and mappers.
- `time.Sleep` in tests, and treating fake-client passes as proof of schema behaviour.
- Hand-editing generated CRD or RBAC YAML.


## Sources

- [Kubebuilder: Good practices](https://book.kubebuilder.io/reference/good-practices)
- [Kubebuilder: Implementing a controller (CronJob tutorial)](https://book.kubebuilder.io/cronjob-tutorial/controller-implementation)
- [Kubebuilder: CRD validation markers](https://book.kubebuilder.io/reference/markers/crd-validation)
- [Kubebuilder: Using finalizers](https://book.kubebuilder.io/reference/using-finalizers)
- [Kubebuilder: Watching resources](https://book.kubebuilder.io/reference/watching-resources)
- [Kubebuilder: RBAC markers](https://book.kubebuilder.io/reference/markers/rbac)
- [Kubebuilder: Configuring envtest](https://book.kubebuilder.io/reference/envtest)
- [Kubebuilder: Multi-version API changes](https://book.kubebuilder.io/multiversion-tutorial/api-changes.html)
- [Kubernetes API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md)

Some controller-runtime details come from working knowledge, not the pages above: the backoff defaults, `Requeue` deprecation, cache options, `OnlyMetadata` and the metrics filters. Check them against the v0.24 godoc before you rely on exact values.

