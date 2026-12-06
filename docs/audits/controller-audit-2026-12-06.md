# Controller audit — 2026-12-06

## Summary

One confirmed HIGH finding: same-kind resources in different namespaces can both claim and manage the same Forgejo object when they use a shared provider. A delete from either claimant can remove the remote object while the other CR still advertises it as managed. No other HIGH/MED finding survived adversarial review.

## Inventory

All controllers run on the single manager in `cmd/manager/main.go` (controller-runtime v0.24.0, Kubernetes libraries v0.36.0). Default cache scope is cluster-wide; no `Cache.DefaultNamespaces` or `ByObject` restriction or transform is configured. Leader election defaults on via `--leader-elect`, with a 60s lease. Reconciler concurrency is not overridden. CRDs are generated into `config/crd/bases` and copied under the Helm chart; RBAC is hand-written in the chart.

| Kind(s) | Reconciler / setup | Watches and work | Finalizers / external state | CRD, RBAC, tests |
|---|---|---|---|---|
| ForgejoProvider | `ProviderReconciler`, `reconciler.go:201,219` | Primary kind, metadata/spec changes; polls Forgejo version | None; Forgejo API read | Generated status CRD; chart ClusterRole; controller tests in `provider_namespace_test.go` and shared integration tests |
| ForgejoOrganization | `OrganizationReconciler`, `reconciler.go:225,290` | Primary kind; Forgejo API | Remote-delete finalizer; Forgejo organization | Generated status CRD; chart ClusterRole; repository integration coverage includes lifecycle paths |
| ForgejoRepository | `RepositoryReconciler`, `reconciler.go:296,438` | Primary kind; Forgejo API | Remote-delete finalizer; Forgejo repository | Generated status CRD; chart ClusterRole; `repository_integration_test.go` |
| ForgejoSSHKey | `SSHKeyReconciler`, `sshkey.go:68,78` | Primary kind; Forgejo API | Remote-delete finalizer; Forgejo user key | Generated status CRD; chart ClusterRole; unit and integration tests |
| ForgejoGPGKey | `GPGKeyReconciler`, `gpgkey.go:79,157` | Primary kind plus indexed Secret and Provider watches | Remote-delete finalizer; Forgejo keys, Secret journal, cluster-scoped GPG state | Generated status CRD; dedicated chart state role; unit, state, envtest and integration tests |
| Team, Membership, RobotAccount, AccessToken, Collaborator, DeployKey, Webhook, PushMirror, BranchProtection, TagProtection, Label | Eleven `managedReconciler` instances from `ManagedSetups`, `reconciler.go:143-163`; shared setup/reconcile in `managed.go:38,42` | One primary-kind controller each; external Forgejo API | Remote-delete finalizer when policy is Delete; some resources also create generated Secrets | Generated status CRDs; chart ClusterRole; `managed_test.go` and shared integration tests |

No controller sets children through owner references. GPG's cluster-scoped trust state is written separately under its dedicated RBAC binding. Status CRDs have status subresources; status types carry observed generation. No envtest suite exercises general conflict behavior across all controller kinds. The GPG API index registration uses `context.Background()` during setup, before reconcile starts.

## Findings

### Shared managed, organization/repository, and SSH-key ownership

| Rule | Severity / verdict | Location and quoted code | Failure scenario | Fix |
|---|---|---|---|---|
| Ownership and fencing before external side effects; enforce uniqueness in the actual provider scope | HIGH — CONFIRMED by independent code trace | `internal/controller/reconciler.go:30-46`: `r.List(ctx, list, client.InNamespace(object.GetNamespace()))`; natural keys at `reconciler.go:87+` contain `ProviderRef` and remote identity but omit `ProviderNamespace`. | Two same-kind CRs in namespaces `team-a` and `team-b` both set `providerNamespace: platform`, `providerRef: forgejo`, and the same remote identity. Each namespace-local list sees only itself, so both pass `ensureUniqueOwner` and both reconcile the same remote object. If one CR with `deletionPolicy: Delete` is deleted, it deletes the shared remote object and clears its finalizer while the other CR remains and reports a stale remote ID. | Check uniqueness across the resolved provider namespace and provider name, including both omitted-namespace and explicit-namespace forms; retain the existing same-namespace behavior. Add a multi-namespace regression test. |

The manager uses a cluster-wide cache, so the code can query candidates across namespaces. Provider authorization for SSH/GPG explicitly supports opted-in namespaces, confirming that shared-provider references are intentional. `ensureUniqueOwner` is also called by SSH reconciliation, so the same gap applies to SSH keys. GPG has separate owner/provenance checks and is not included in this finding.

## Cross-cutting review

- Return paths use errors for API failures or bounded `RequeueAfter`; no deprecated `Requeue: true` was found. Forgejo calls receive reconcile context and provider-specific HTTP timeout.
- Primary-resource predicates ignore status-only events while retaining generation, metadata, finalizer and deletion changes. GPG watches use field-indexed lists; mapper list failures currently return no requests without logging. This can delay a Secret or Provider-triggered update until a later timed reconcile, but no separate persistent failure was confirmed.
- Status goes through the status subresource. Several controllers use full `Status().Update` and object `Update`, and status writes are not consistently skipped when unchanged. This is avoidable API traffic; no conflict storm was established.
- RBAC is hand-written and the main ClusterRole grants broad Secret CRUD and cluster-wide custom-resource verbs. Secret access supports generated credentials and provider references across namespaces, but least-privilege scoping should be reviewed separately against deployment requirements.
- CRD schemas are generated and chart copies exist. Status subresources are present. The cluster-scoped GPG state CRD intentionally carries durable provenance; no uncontrolled status-list growth was found in the reviewed paths.
- The manager is leader-elected by default. The startup flag is logged only for empty `POD_NAMESPACE` (which disables GPG); effective manager configuration is otherwise not logged.
- Repo tests cover finalizer and deletion behavior for selected kinds; this audit did not run tests or inspect live cluster state.

## Fix first

1. **HIGH — Close the provider-scoped duplicate-ownership gap.** Resolve provider namespace/name and check candidates across the scope shared by the remote Forgejo identity. Add a two-namespace regression test. Small to medium.

## Checklist scorecard

| Controller group | Ownership / fencing | Return and wait behavior | Watches / predicates | Cache / leader | Status / CRD | RBAC | Delete / conflict tests |
|---|---|---|---|---|---|---|---|
| Provider | pass | pass | pass | pass | pass | partial | partial |
| Organization | fail (shared scope) | pass | pass | pass | partial (full updates) | partial | partial |
| Repository | fail (shared scope) | pass | pass | pass | partial (full updates) | partial | partial |
| SSHKey | fail (shared scope) | pass | pass | pass | partial (full updates) | partial | pass for selected paths |
| GPGKey | pass within its checked scope | pass | partial (mapper errors dropped) | pass | pass | partial | pass for selected paths |
| Managed kinds | fail (shared scope) | pass | pass | pass | partial (full updates) | partial | partial |

`partial` means the audit found the broad capability but also a convention gap, such as hand-written broad RBAC or unconditional full status updates. No unsupported failure is inferred from those gaps.

## Refuted findings

- Repository deletion on a missing remote repository wedges its finalizer — refuted: `RepositoryReconciler` treats remote NotFound as successful deletion before removing the finalizer (`reconciler.go:308-315`).
- Managed reconciliation reaches Forgejo before duplicate-owner validation — refuted: it constructs a client from Kubernetes Provider and Secret reads, then invokes `ensureUniqueOwner` before the remote reconcile call (`managed.go:47-65`).
