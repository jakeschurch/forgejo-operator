# Controller audit (full) — 2026-12-06

Scope: all 17 reconcilers in `internal/controller/` (about 3.6k non-test lines), the
Forgejo HTTP client (`internal/forgejo/`), manager setup (`cmd/manager/main.go`),
the 17 CRDs, and the Helm chart (RBAC, NetworkPolicy, Deployment). Commit `ce8ad7`
on `main`; line numbers are at that commit. controller-runtime v0.24.0, k8s libraries
v0.36.0.

The review was read-only, against the bundled controller design standard: the repo
has no standard of its own, and `docs/api-contract.md` serves as the statement of
intended behaviour.

**Method:**
- Six first-pass reviewers, one per slice:
  - Provider, Organization and Repository;
  - the generic managed kinds;
  - deploy key and push mirror;
  - access tokens;
  - SSH keys;
  - GPG keys.
- 34 merged HIGH/MED candidates, each checked by **two independent adversarial
  verifiers**. Verifiers saw the claim and location, not the reviewer's reasoning.
- Cross-cutting checks done in person:
  - CRDs regenerated and diffed;
  - live CRDs diffed against the repo;
  - RBAC checked with `kubectl auth can-i`;
  - live CR state and operator logs read.

The cluster was used only through `get`, `logs`, `top` and `auth can-i`.

The first-pass audit [controller-audit-2026-12-06.md](controller-audit-2026-12-06.md)
was treated as leads; see [Delta vs first pass](#delta-vs-first-pass).

**Severity:**
- **HIGH:** wedges a resource or finalizer forever, loses or double-applies work,
  orphans or destroys external state, or breaks a trust boundary or the release path.
- **MED:** hot loop, conflict storm, user-visible stale or wrong state, unbounded
  growth, informer sprawl.
- **LOW:** hygiene.

**Verdicts:**
- **CONFIRMED:** traced end to end, observed live, or reproduced.
- **PLAUSIBLE:** traced, but a precondition is unobserved.

**Trust context for the security items:** live, only admin-equivalent principals can
write `forgejo.jakeschurch.com` CRs: cluster-admin, the Argo CD controller and
server, kro, and the GC. No aggregated roles exist. So K5, K6 and K7 are rated for
*this* deployment. They become HIGH the moment a tenant namespace is granted CR
create rights.

## Summary

| Severity | CONFIRMED | PLAUSIBLE |
|---|---|---|
| HIGH | 7 (K1, K3, K4, K9, K10, K11, K14) | 1 (K26) |
| MED | 17 | 3 (K18, K29, K34) |
| LOW | 30+ (single review) | – |

The most important findings:

1. **One bad duration string crashloops the whole operator (K14, reproduced in envtest).**
   - Affected fields: `ForgejoProvider.spec.requestTimeout` and `ForgejoGPGKey.spec.rotation.{after,gracePeriod}`, all CRD `type: string` with no pattern.
   - The apiserver accepts `90d`, then typed List/Get fail to decode (`time: unknown unit "d"`).
   - On a running pod, that kind's cache stalls.
   - On the next restart the cache never syncs and the manager exits silently, so every controller for every kind stops.
   - Latent today: all live values are valid.
2. **Finalizers wedge when the Provider goes first (K1).**
   - Org, Repo, the 11 managed kinds, Delete-policy SSH keys and human tokens all need a live Provider, its token Secret, and for SSH current authorization, before they will release the finalizer.
   - Namespace teardown or an Argo prune that removes the Provider first leaves every Delete-policy CR Terminating forever.
   - Flipping it to Orphan doesn't help.
3. **Duplicate natural keys deadlock deletion (K3, K4).**
   - `ensureUniqueOwner` is symmetric, counts Terminating peers and gates the delete branch.
   - A GitOps rename (create B, delete A) deadlocks both CRs.
   - It is namespace-local, so two namespaces sharing a provider can double-claim, and one can delete the other's remote object (K4 is the first pass's HIGH, re-confirmed).
4. **Robot credentials drift out of sync with Forgejo (K9, K10).**
   - A `rotationNonce` bump on a robot account rewrites the password Secret but never changes the Forgejo password. Robot token mint/revoke then gets 401 forever.
   - A lost or deleted token Secret leaves a live token whose name blocks every re-mint (400 every minute, forever).
5. **Push mirror creation is blocked by the chart's own NetworkPolicy (K11, live).**
   - The destination guard must read GitHub refs, but the default NetworkPolicy has no internet egress.
   - Every new external mirror, and every credential rotation, is permanently blocked.
   - `forgejo/fleet-tuner-github` is stuck at `DestinationRefsUnreadable` today.
6. **The operator is mostly blind (K19, K20).**
   - `ctrl.SetLogger` is never called (the live log says so), and most reconcile errors are swallowed into `RequeueAfter: 1m`.
   - Secure metrics are on, but the ClusterRole can't create TokenReviews or SubjectAccessReviews, so every scrape fails.

## Inventory

All controllers run on one manager:

| Setting | Value |
|---|---|
| Cache scope | Cluster-wide; no `DefaultNamespaces`, `ByObject` or managed-fields transform |
| Leader election | On (`--leader-elect`); lease 60s / renew 40s / retry 10s |
| `EnableWarmup` | true |
| `MaxConcurrentReconciles` | Never set, so 1 worker per controller |
| Replicas | 1 live |
| Readiness | Gated on cache sync |
| GPG controller | Only when `POD_NAMESPACE` is set (the chart sets it) |
| Logger | **No `ctrl.SetLogger`** |

| Kind(s) | Reconciler / setup | Watches, predicates | Finalizer / external state / children | CRD | Tests |
|---|---|---|---|---|---|
| ForgejoProvider | `ProviderReconciler` `reconciler.go:199-221` | `For` + `WithEventFilter(primaryResourceChanges)` | None. `GET version` probe. 1m/10m poll | Markers; status subresource; CEL url immutable; `requestTimeout` free string | `provider_namespace_test.go` (via others); no unit test of its own |
| ForgejoOrganization | `OrganizationReconciler` `reconciler.go:223-292` | same | `remote-delete` if Delete; Forgejo org | CEL providerRef+name immutable | No unit test |
| ForgejoRepository | `RepositoryReconciler` `reconciler.go:294-440` | same | finalizer; Forgejo repo (create/migrate/adopt, PATCH, topics) | CEL providerRef+owner+name; `visibility` no enum | `repository_integration_test.go` (no delete/duplicate path) |
| Team, Membership, RobotAccount, AccessToken, Collaborator, DeployKey, Webhook, PushMirror, BranchProtection, TagProtection, Label | 11 × `managedReconciler` `managed.go:28-107`, from `ManagedSetups` `reconciler.go:143-163` | same | finalizer if Delete. Generated Secrets: robot password, robot/human token. In-memory deploy-key budget map | CEL per kind (no providerNamespace) | `managed_test.go` (fake client), `branch_protection_integration_test.go`, `forgejo_integration_test.go` |
| ForgejoSSHKey | `SSHKeyReconciler` `sshkey.go:68-147` | `For` + predicate | finalizer if Delete; Forgejo user key via Sudo; provider allowlist | CEL incl. providerNamespace; print columns | `sshkey_test.go`, `sshkey_integration_test.go` |
| ForgejoGPGKey (+ ForgejoGPGKeyState) | `GPGKeyReconciler` `gpgkey.go:79-264` | `For` + predicate; `Watches(Secret)` and `Watches(ForgejoProvider)` via 3 field indexes | finalizer always; Forgejo GPG keys; output Secret; cluster-scoped state CR read via APIReader | CEL incl. providerNamespace; durations free strings | `gpgkey_test.go`, `gpgkey_state_test.go`, **`gpgkey_envtest_test.go` (only envtest in repo)**, integration |

**Other inventory facts:**
- **RBAC:**
  - Hand-written in `charts/forgejo-operator/templates/rbac.yaml`, with no `+kubebuilder:rbac` markers.
  - The ClusterRole has full verbs on all 16 namespaced CRs and full CRUD on `secrets`.
  - It grants `*/status` and `*/finalizers` get, update and patch.
  - Events create and patch; leases go through a Role.
  - A separate ClusterRole covers `forgejogpgkeystates` (get, create, update, patch, delete).
- **CRDs:**
  - Generated by controller-gen v0.16.5; the CI `generate:drift` gate (`ci/releases/forgejo-operator/pipeline.yaml`) diffs them.
  - A regen during this audit was clean, and all 17 live schemas equal the repo's.
  - Shipped from the chart's `crds/` directory, which Helm never deletes.
- **Live CRs:**

  | Kind | Count | Delete policy |
  |---|---|---|
  | Collaborators | 84 | 2 |
  | Deploy keys | 41 | 21 |
  | Labels | 36 | 0 |
  | Webhooks | 33 | 11 |
  | Access tokens | 18 | 3 |
  | Repos | 17 | 0 |
  | Robot accounts | 15 | 2 |
  | Push mirrors | 10 | 0 |
  | Branch protections | 3 | 1 |
  | GPG keys | 2 | 1 |
  | Providers | 2 | – |
  | SSH keys | 1 | 0 |

  Two providers named `code-jakeschurch` (namespaces `argo` and `forgejo`) point at the same URL. CRs in `argo`, `argocd`, `backstage` and `fleet-tuner` use `providerNamespace: forgejo`. All CRs are Ready except `forgejo/fleet-tuner-github` (K11).
- **Pattern counts (non-test):**
  - `Requeue: true`: 0.
  - Error together with `RequeueAfter`: 0.
  - Error swallowed into `RequeueAfter: 1m` with `nil`: 5 sites.
  - `context.Background()` in reconcile: 0 (1 at setup).
  - `.Update(ctx` on the object or a Secret: 17; `Patch(`: 0; `Status().Update`: 5; `MergeFromWithOptimisticLock`: 0.
  - `SetStatusCondition`: used through `setStatus` and `gpgCondition`, both with ObservedGeneration.
  - `time.Sleep`: 0 (`sleep(ctx)` is bounded at about 450ms).
  - `+kubebuilder:rbac`: 0.

## Findings

Each row gives the ID, severity and verdict, then the location with quoted code, the
rule broken, the failure scenario and the fix with its size (S/M/L).

### Shared deletion / ownership path (Org, Repo, managed, SSH)

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K1 | **HIGH — CONFIRMED** (2/2) | `reconciler.go:230-235`, `301-306`; `managed.go:51-55`; `sshkey.go:236-239`; `human_access_token.go:172-185`. `api, err := r.providerClient(...); if err == nil { err = r.ensureUniqueOwner(...) }; if err == nil && !object.DeletionTimestamp.IsZero() {` | Finalizer removal must be bounded and must not depend on optional external prerequisites. | `kubectl delete ns team-a` deletes the ForgejoProvider and token Secret, which have no finalizer. Delete-policy CRs then fail `get provider` on every pass and stay Terminating forever, and so does the namespace. Flipping to `Orphan` (the contract's escape hatch, `api-contract.md:319`) doesn't help either: the Orphan branch still sits behind `providerClient`. SSH Delete also needs *current* authorization (allowlist, non-admin, user exists). | Resolve deletion first. Orphan, or a finalizer without a recorded remote ID, releases with no provider access. Delete with the provider gone sets a `ProviderUnavailable` condition and returns an error (backoff). (M) |
| K2 | MED — CONFIRMED (2/2) | `reconciler.go:234-247` (Org), `305-318` (Repo): `if err == nil { ...remove finalizer... } } return ctrl.Result{}, nil` | Transient failure → return the error; never swallow it. | The DELETE of org/repo hits 500 or a timeout. The function returns `nil` with no status write and no RequeueAfter. The periodic resync keeps the generation, so `primaryResourceChanges` drops it. The CR sits Terminating until an operator restart or a metadata edit, with no reason anywhere. `managed.go:92-96` handles the same case correctly. | Fall through to `setStatus` + error return, as managed does. (S) |
| K3 | **HIGH — CONFIRMED** (2/2) | `reconciler.go:42-47`: `if ok && other.GetName() != object.GetName() && naturalKey(other) == key { return fmt.Errorf(...already claimed by...) }`, called before the delete branch (`reconciler.go:232, 303`, `managed.go:53`) | Ownership check is fencing and must be asymmetric; deletion must not depend on peers. | GitOps rename: A (Delete policy) is renamed to B. Argo creates B and then prunes A. A is now Terminating and cannot pass `ensureUniqueOwner` because B exists, and B is Degraded because A exists. Both are stuck until a human removes the finalizer by hand. SSH is exempt: its delete branch runs before the check (`sshkey.go:84-97`). | Skip Terminating peers. Pick a deterministic winner (oldest `creationTimestamp`, then name), or record the claim in status. Never run the check on the delete path. Test with envtest. (M) |
| K4 | **HIGH — CONFIRMED** (code; 2/2; V1b rated it MED because there is no live duplicate today). First-pass finding, bead `forgejo-operator-work-zmj` | `reconciler.go:35`: `r.List(ctx, list, client.InNamespace(object.GetNamespace()))`; `naturalKey` `reconciler.go:87-126` keys on `Spec.ProviderRef` name only | Uniqueness must cover the real remote scope. | `argo/repo-x` (provider `argo/code-jakeschurch`) and `forgejo/repo-x` (`providerNamespace: forgejo`) both target `jake/x` on the same URL. Each sees only itself and both reconcile. Deleting the Delete-policy one destroys the repo the other still declares. The reverse also happens: two same-namespace CRs on *different* providers with the same name are falsely flagged as duplicates. SSH: both adopt by fingerprint. | Key on the resolved provider URL plus the remote identity. List cluster-wide through a field index on that key. Combine with K3's tie-break. (M) |
| K8 | MED — CONFIRMED (2/2) | `managed.go:62-66`: `if err == nil && id != "" { status.RemoteID = id ...}`; `managed.go:479`: `if id == "" { return nil }` | Status is not a database; cleanup must find remote state by its natural key. | A ForgejoTeam is POSTed, but the repo PUT fails on every pass (the repo isn't created yet). RemoteID stays empty because it is written only after a fully successful pass. Deleting the Delete-policy CR then removes the finalizer and orphans the team and its grants. The same applies to generated Secrets, which are recorded only on success. | Record RemoteID as soon as the remote object exists. On delete with an empty ID, look it up by natural key. (S-M) |

### Trust boundary and Secret ownership

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K5 | MED here; HIGH if tenants get CR RBAC — CONFIRMED (2/2) | `reconciler.go:192-197`: `if c.ProviderNamespace != "" { return c.ProviderNamespace }`, used unchecked at `reconciler.go:230, 301`, `managed.go:51`. Allowlists exist only in `sshkey.go:160`, `gpgkey.go:279`, `human_access_token.go:25` | Least privilege; cross-namespace references need opt-in. | Any principal who can create a ForgejoRepository/Webhook/Collaborator/DeployKey in *any* namespace can set `providerNamespace: forgejo`. The operator then uses the site-admin token to create, adopt, patch or (Delete policy) delete any org or repo, add collaborators or deploy keys, and point webhooks anywhere. Today only admin-equivalent principals write these CRs, so this is latent. | Add `allowedNamespaces` to ProviderSpec for all kinds, as SSH and GPG have. Refuse otherwise (condition `ProviderNotAuthorized`). (M) |
| K7 | MED — CONFIRMED (2/2) | `managed.go:181-211` (`generatedSecret` adopts or overwrites by name; an unannotated Secret is overwritten at `:206-207`); robot token `managed.go:320-324`; finalizer deletes `status.GeneratedSecrets` `managed.go:79-85`. Test `managed_test.go:1952` asserts the overwrite | Never adopt or delete an object you can't prove you own; contract `api-contract.md:306-307`. | A robot account's `passwordSecretName` (or a token's `secretName`) collides with an existing Opaque Secret, such as an app's DB credentials. The operator overwrites it. On Delete-policy finalize it deletes it. The human token path refuses this case; the robot path doesn't. | Require an ownership label/annotation (or an owner ref) before Update or Delete; refuse otherwise. (S) |
| K12 | MED — CONFIRMED (2/2) | `managed.go:279-283`: `err = api.Do(ctx, GET, "users/"+esc(v.Spec.Username)...); if isNotFound(err) { POST admin/users }`, so any existing user is adopted. `managed.go:495`: `path = "admin/users/" + esc(v.Spec.Username)` | Adoption must not cross into objects of another class; destructive delete needs a proven claim. | ForgejoRobotAccount `username: alice` (a human) with `deletionPolicy: Delete`. Deleting the CR issues `DELETE admin/users/alice`. If alice owns no repos or orgs, the user is deleted. If they do, Forgejo refuses with 422 and the finalizer wedges. | Refuse to adopt admins and non-operator-created users (mark them at create, e.g. `full_name` or `login_source`). Adopt with Orphan semantics only. (S) |
| K6 | LOW here / MED latent — PLAUSIBLE (2/2) | `robot_access_token.go:26-50` matches the robot on `ProviderRef` name + username in the token's namespace. The password goes to `api.DoBasic` (`managed.go:317`) on the client built from the token's own `providerNamespace` | Credentials go only to the provider they were minted for. | A token CR sets `providerNamespace` to a namespace with an attacker's ForgejoProvider of the same name. The robot password is sent by basic auth to the attacker URL. Blocked today by NetworkPolicy egress and by CR RBAC. | Resolve the robot by the same provider namespace and name, or by an explicit `robotAccountRef`. (S) |
| K13 | LOW — CONFIRMED (path resolution) | `reconciler.go:259, 275, 327, 360, 363`: `"orgs/"+object.Spec.Name`, `"repos/" + object.Spec.Owner + "/" + object.Spec.Name` are unescaped; DELETE uses `esc()` | Escape every path segment; validate the name pattern in the schema. | `owner: "x/../../admin/users"` resolves to `/api/v1/admin/users/...` (verified with `url.Parse`). An exploit needs GET 200 and then a PATCH with a repo payload. Mostly subsumed by K5. | `repoPath()`/`esc()` everywhere plus a CRD `Pattern` on owner/name. (S) |

### Robot accounts and access tokens

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K9 | **HIGH — CONFIRMED** (2/2) | `managed.go:272-283`: `secret, err := r.generatedSecret(ctx, v, name, "password", v.Spec.RotationNonce)` … `GET users/<u>`; only `if isNotFound(err) { POST admin/users ... }`. No PATCH of the password exists anywhere | Level-triggered: desired state (the password in the Secret) must be pushed to the remote. | Bump `rotationNonce` on a robot account, or delete its password Secret. The Secret now holds a new password that Forgejo never received. Every robot ForgejoAccessToken mint, rotate and revoke (`DoBasic`) gets 401, all Ready=False. A Delete-policy token CR wedges in Terminating because the revoke fails while the user still exists (`robot_access_token.go:98-109`). The old password stays valid. | When the Secret's nonce differs from the applied one, `PATCH admin/users/<u>` with the password, and record the applied nonce in status. (S) |
| K10 | **HIGH — CONFIRMED** (2/2) | `managed.go:295-297` returns early only if the Secret has the token. `:307` revokes only `if exists && managed && nonce != ...`. `:317` `api.DoBasic(POST users/<u>/tokens ...)`. Retries come from `client.go:115-135` (POST retried on transport error or 5xx) | Non-idempotent external create needs recovery for "already exists"; no unbounded per-key loop. | The token Secret is deleted (or the POST response is lost: timeout, then the client re-POSTs, or a crash before the Secret write). The token named `v.Spec.Name` still exists in Forgejo. Every pass re-POSTs and gets 400 "name already used", forever. A nonce bump doesn't help because the revoke path requires an existing managed Secret. | On "name exists" with no Secret, revoke by name (`findRobotToken` already exists) and re-mint. Don't retry POSTs in the client. (S) |
| K27 | MED — CONFIRMED (2/2) | `managed.go:295-297` (`return v.Spec.Username + "/" + v.Spec.Name, nil` when the Secret matches; scopes are never compared); `:307-319` revokes before minting | Spec edits must re-converge, or be immutable through CEL. | Narrowing `scopes` is ignored while the CR reports Ready. Renaming `secretName` re-POSTs the same token name and gets the K10 400 loop, leaving the old Secret orphaned. Rotation revokes the live token *before* minting: if the mint then fails, consumers hold a dead token. | Make `scopes`/`secretName` immutable (CEL) or rotate on change. Mint under a temporary name, then revoke the old token. (S-M) |

### Push mirrors and deploy keys

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K11 | **HIGH — CONFIRMED (live)** (V1b HIGH, V1a MED) | `push_mirror.go:173` `if err := r.pushMirrorDestinationGuard(ctx, api, v, credential)` (create) and `:147` (rotation) → `gitrefs.go:25` `readAdvertisedRefs` against the destination. Chart `templates/networkpolicy.yaml` allows egress only to the apiserver, the forgejo ns `:3000` and DNS | The default deployment must be able to perform the controller's own steps. | Live: `forgejo/fleet-tuner-github` → `Ready=False DestinationRefsUnreadable: ... context deadline exceeded`, with an empty remoteID. Every new GitHub/Codeberg mirror is blocked forever, and so is every credential rotation, which leaves the existing mirror on a stale credential. The other 9 mirrors are Ready only because they were adopted (`:136-143`, no guard). | Add a chart value for mirror egress (FQDN or CIDR, plus a CiliumNetworkPolicy `toFQDNs`), or run the guard through Forgejo itself. Surface the reason `EgressBlocked`. (S) |
| K24 | MED — CONFIRMED (interval/syncOnCommit) / PLAUSIBLE (duplicates) | `push_mirror.go:136-143`: when `v.Status.CredentialHash == hash` the code does `return id, nil`; interval and sync are sent only at create (`:191`); `findPushMirror` matches `remote_address` by exact string (`:222`) | Spec edits re-converge; identity must not depend on server-side normalisation. | Changing `interval: 8h → 10m` is never applied while the CR reports Ready. If Forgejo ever rewrites `remote_address` (e.g. strips `.git` or userinfo), no match is found and a new mirror is POSTed every 10 min. All 10 live URLs are canonical today. | PATCH interval/sync on drift. Match by `status.remoteID` (remote_name) first. (S) |
| K25 | MED — CONFIRMED (2/2) | `managed.go:718-719`: `if deployKeyIdentity(remote.Key) != want { return "", errors.New("adopted deploy key differs; rotate with a new title") }`; budget `managed.go:31-35` is an in-memory map | Spec edits re-converge; an unbounded-loop guard must survive restarts. | Rotating a compromised deploy key by changing `publicKey` (title unchanged) fails forever, and **the old key stays authorised**. The recreate budget and the "keyless" orphan reason are lost on restart or failover (3 more recreates each time), and map entries are freed only on convergence. | Treat a publicKey change as delete-then-create under the existing budget, or make `publicKey` immutable through CEL. Persist the budget and orphan flag in status. (S-M) |
| K26 | HIGH (latent) — PLAUSIBLE (2/2) | `push_mirror.go:236-240`: `mirror, found, err := findPushMirror(ctx, api, v); if err != nil { return "", fmt.Errorf("look up push mirror to delete: %w", err) }`, with no NotFound check | A finalizer must release when the remote is already gone. | A Delete-policy push mirror with an empty or legacy remoteID, where the repo was deleted first: the listing returns 404 → error → the finalizer stays forever. All 10 live mirrors are Orphan. | `if isNotFound(err) { return "", nil }`. (S) |
| K23 | LOW — PLAUSIBLE; redirect leak REFUTED | `gitrefs.go:17,25-58`: no URL validation, `http://` allowed, up to 64 MiB read into memory | Validate untrusted URLs; bound memory. | A hostile destination could OOM the 256 Mi pod. This needs egress that the default NetworkPolicy blocks. Go drops `Authorization` on a cross-host redirect, so there is no credential leak through redirects. | Require `https://`, cap the read at a few MiB. (S) |

### Repository, Organization, managed field semantics

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K15 | MED — CONFIRMED (2/2) | `api/v1alpha1/types.go:111…329`: every CommonSpec XValidation covers `providerRef` but not `providerNamespace` (contrast `sshkey_types.go:12`, `gpgkey_types.go:8`). The contract says "Provider … fields are immutable" | Natural-key fields are immutable via CEL. | Editing `providerNamespace` from `argo` to `forgejo` moves the CR to another provider (and possibly another instance). The old remote object is orphaned, and the Delete finalizer later deletes on the *new* instance. | Add the SSH/GPG `has()`-aware providerNamespace rule to every CommonSpec kind. (S) |
| K16 | MED — CONFIRMED (2/2) | `reconciler.go:400-402`: `if spec.Visibility != "" { payload["private"] = spec.Visibility == "private" }`; CRD `visibility: type: string` with no enum | Validation lives in the schema. | `visibility: Private` (or `limited`, or a typo) makes the repo **public**, and the PATCH re-asserts it every 10 minutes. | `+kubebuilder:validation:Enum=public;private` (and the org equivalent). (S) |
| K28 | MED — CONFIRMED (2/2) | `types.go:26` `Prune bool` is never read; Team repos `managed.go:245-249` and membership teams `:257-265` are only PUT | Contract: "Collections are pruned only with `prune: true`" (`api-contract.md:6`). | Removing a repo from `ForgejoTeam.spec.repositories` with `prune: true` leaves the team's access in place while the CR reports Ready. | Implement prune (list, diff, DELETE), or remove the field and the contract line. (M) |
| K31 | MED — CONFIRMED (code; Forgejo PATCH semantics from memory) | `managed.go:405-409`: `if len(v.Spec.PushAllowlistUsers) > 0 \|\| v.Spec.PushAllowlistDeployKeys { payload["enable_push_whitelist"] = true ... }` | Level-triggered: clearing a field must clear the remote. | Removing the last push-allowlist user from the spec leaves the old allowlist in force on `main` while the CR reports Ready. Live: `fleet-config-main` has 3 users. | Always send `enable_push_whitelist` (false when empty). (S) |
| K29 | MED — PLAUSIBLE (deploy-key part REFUTED) | One-page reads: webhooks `managed.go:365`, labels `?limit=100` `:444` (server clamps to 50), team search `:222, :900`, push mirrors `push_mirror.go:218`, tag protections | Lists must paginate before adopt or prune decisions. | A repo with more than 30 hooks (or more than 50 labels): the CR's hook isn't on page 1, so a duplicate is POSTed every pass. | Paginate (`findDeployKey` `:803-839` already does). (S) |

### Status, observability, operability

| ID | Sev / verdict | Location and code | Rule | Failure scenario | Fix (size) |
|---|---|---|---|---|---|
| K14 | **HIGH — CONFIRMED (envtest repro)** (2/2) | `types.go:46` `RequestTimeout metav1.Duration`, `gpgkey_types.go:58,62` `After`/`GracePeriod *metav1.Duration`, rendered as CRD `type: string` with no pattern (`..._forgejoproviders.yaml:99-100`, `..._forgejogpgkeys.yaml:81-89`) | Schema validation must reject anything the typed client can't decode. | A user writes `rotation.after: 90d` (a natural spelling). The apiserver accepts it. **On a running pod**, the already-synced informer fails to decode that object, so that kind's cache stalls (updates are lost or the watch errors; this was not reproduced on a running pod). **On the next restart** (deploy, node drain, OOM), the typed List fails with `time: unknown unit "d"` and `WaitForCacheSync` returns false. Controller warmup/sync times out and the manager exits via `os.Exit(1)` (`main.go:79-81`) **without printing the error**: a crashloop of every controller. `requestTimeout: 30sec` on a Provider does the same and breaks every kind, because every reconcile Gets the Provider. The repro (envtest, fresh start) has four steps: (1) install the repo CRDs; (2) create a ForgejoProvider with `requestTimeout: "7d"`, which is accepted; (3) a typed `client.List` returns `time: unknown unit "d"`; (4) the manager cache's `WaitForCacheSync` returns false. Live exposure: none today (both Providers use `15s`; both GPG keys use `2160h`/`336h`). | Add `+kubebuilder:validation:Pattern` (Go duration regex) or `Format=duration` plus CEL `duration(self) >= duration('1h')` on all three fields. (S) |
| K19 | MED — CONFIRMED (live) | `cmd/manager/main.go`: no `ctrl.SetLogger(...)`. `if err != nil { os.Exit(1) }` at `:51, 68, 76, 79`. Live log: `[controller-runtime] log.SetLogger(...) was never called; logs will not be displayed.` | Operability: gated behaviour must speak; errors must be logged. | Every controller-runtime log line is discarded, including "Reconciler error", leader election and cache sync. A setup or startup failure exits with no message (see K14). Combined with K17, reconcile errors exist only in status conditions. | `ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))`; log `err` before every exit. (S) |
| K20 | MED — CONFIRMED (live `can-i`) | `main.go:40-41`: `metrics.FilterProvider = filters.WithAuthenticationAndAuthorization`, while the chart ClusterRole lacks `tokenreviews`/`subjectaccessreviews` create. `kubectl auth can-i create tokenreviews --as=system:serviceaccount:forgejo:forgejo-operator` → `no` (same for SAR) | RBAC must cover the APIs the binary calls. | Every scrape of `:8443/metrics` fails authn/authz, so there are no workqueue, reconcile-error or rest-client metrics. The chart ServiceMonitor also has no bearer token or TLS config. | Add `authentication.k8s.io/tokenreviews` and `authorization.k8s.io/subjectaccessreviews` `create`. Give the ServiceMonitor `authorization` + TLS. (S) |
| K32 | MED — CONFIRMED (live; V2b rated it LOW) | `gpgkey.go:170-171`: `gpgCondition(&key, "EmailVerified", metav1.ConditionUnknown, "NotChecked", ...)`; `gpgCondition(&key, "KeyRegistered", metav1.ConditionUnknown, ...)` at the start of every pass | Conditions reflect observation; `lastTransitionTime` changes only on a real transition. | True→Unknown→True in memory every pass resets `lastTransitionTime`. Live: both GPG keys have `lastTransitionTime == lastReconciliationTime`. Any early error (a provider blip) persists a healthy key as `Unknown`. | Set Unknown only when the step genuinely didn't run *and* there's no prior value; otherwise leave it. (S) |
| K33 | MED — CONFIRMED (2/2; V2b LOW) | `gpgkey.go:346-349`: `if other.Name != key.Name && other.Spec.SecretRef.Name == key.Spec.SecretRef.Name { return errors.New("Secret is already claimed by another ForgejoGPGKey") }` | Ownership checks must be asymmetric (same class as K3). | A second CR (even an unauthorized one) naming the same `secretRef` halts rotation and retirement for the working owner. | The journal-proven owner wins, and only the newcomer is refused. (S) |
| K34 | MED — PLAUSIBLE (2/2) | `gpgkey.go:335-340` rejects only `<= 0`; `gpgkey.go:258-263` `RequeueAfter: max(time.Second, delay)` | No unbounded per-key loop; schema minimums. | `rotation: {after: 1s, gracePeriod: 1s}` mints, registers and retires a key about once a second per CR. The 64-key cap never trips, because retirement frees capacity. | CEL minimum (e.g. `after >= 1h`, `grace >= 1m`). (S) |
| K21 | MED — CONFIRMED (2/2) | `sshkey.go:105-111` / `151-175`: an authorization failure only becomes status; there's no revoke path (GPG revokes, `gpgkey.go:198-228`) | Withdrawing credential policy should withdraw the credential (as GPG does). | The provider removes `jake` from `sshKeys.allowedUsers`, or `jake` becomes an admin. The registered key keeps granting git-over-SSH as that user indefinitely. The contract is silent for SSH. | Mirror GPG: debounce, then delete the recorded key. Or document that SSH keys are not revoked. (M) |
| K18 | MED — PLAUSIBLE (2/2) | `client.go:130-131, 173-177`: `retryAfter, _ := strconv.Atoi(resp.Header.Get("Retry-After"))` with no cap; no `ReconciliationTimeout`; `RequestTimeout` has no max; push-mirror guard 30s plus per-ref calls | Bound every wait. | One slow or rate-limiting provider (or `Retry-After: 3600`) blocks the single worker of that kind, stalling every other namespace's CRs of that kind. Live: the fleet-tuner guard burns about 30s of the push-mirror worker each minute. | Cap Retry-After (e.g. 30s); per-reconcile `context.WithTimeout`; `MaxConcurrentReconciles` 2-4. (S) |

## Cross-cutting

1. **Errors are swallowed into a fixed 1m requeue (K17, LOW).**
   - 5 sites do `return ctrl.Result{RequeueAfter: time.Minute}, nil`: `reconciler.go:215, 286, 387`, `managed.go:103`, `sshkey.go:141`, `gpgkey.go:254`.
   - It isn't a hot loop, because the predicate drops status-only updates. But it means no backoff, no jitter, no `controller_runtime_reconcile_errors_total`, and (with K19) no log.
   - A permanent 4xx (a RobotAccount without an email, a blocked mirror) re-hits Forgejo and GitHub every minute forever.
   - Fix: return the error for transient failures. For classified permanent failures, set a condition and return `RequeueAfter: 10m+jitter`.
2. **The predicate is sound, and one consequence is K2.** `primaryResourceChanges` (`events.go:13-24`) passes generation, labels, annotations, finalizers and deletionTimestamp, and drops status-only changes and resyncs. Any branch that returns `nil` without `RequeueAfter` is therefore never revisited.
3. **Write discipline (LOW):**
   - Finalizers use `r.Update(ctx, object)` (8 sites) and status uses full `Status().Update` (5 sites); there are no Patches and no optimistic lock beyond the implicit resourceVersion.
   - Every pass writes status, because `LastReconciliationTime = now`. That is 260+ CRs × 6 writes/h, about 1.6k status writes/h, with no no-op skip.
   - Adding a finalizer re-triggers a full second pass.
   - Remote writes (repo PATCH, topics PUT, org PATCH, team PUTs) are blind every 10 min, with no drift check.
4. **Cache scope (LOW today):**
   - The cluster-wide cache with no managed-fields transform caches every Secret in the cluster. GPG's `Watches(&corev1.Secret{})` plus cached `Get`s of provider tokens start the informer.
   - Live that is 402 Secrets at 59 Mi against a 256 Mi limit: fine here, but it scales with the cluster, and the ClusterRole has to grant cluster-wide Secret list/watch.
   - Fix: `cache.Options{ByObject: {&corev1.Secret{}: {Label: ...}}}` or `DefaultTransform: cache.TransformStripManagedFields()`; read provider tokens with the APIReader.
5. **Leader gating:** fine. There's one manager with election, and there are no runnables, GC sweeps or singletons outside the controllers. The deploy-key budget map is per process (K25).
6. **RBAC vs actual calls:**

   | Area | Status | Detail |
   |---|---|---|
   | Metrics authn/authz | **Missing** | tokenreviews and subjectaccessreviews `create` (K20) |
   | Secret write | **Excess** | Cluster-wide create, update, patch and delete on `secrets`. Needed only in CR namespaces; a label-scoped cache plus webhook isn't possible with RBAC, so document it or switch to namespaced Roles per tenant |
   | CR spec write | **Excess** | create, patch and delete on all 16 CR kinds. The controller never creates or deletes its own CRs; it only needs update for finalizers (and patch once K-fixes move to Patch) |
   | `*/status`, `*/finalizers` | OK | Used |
   | `forgejogpgkeystates` | OK | Correct and narrow |
   | Events | OK | `GetEventRecorderFor` is deprecated in v0.24; migrating needs `events.k8s.io` |
7. **CRD schemas** (in the format of the foundrybox CRD audit):

   | Check | Result |
   |---|---|
   | Generated from markers | yes; CI drift gate; regen clean; live == repo |
   | Status subresource | 16/16 namespaced kinds (GPGKeyState has no status, by design) |
   | `status.observedGeneration` + condition ObservedGeneration | yes (`CommonStatus`, `setStatus`) |
   | Conditions `+listType=map` / `listMapKey=type` | **no**, on every kind (LOW; harmless while status is written with Update, wrong once moved to Patch) |
   | `maxItems` on lists | **none** (`spec.topics`, `events`, `repositories`, `status.managedKeyIDs`, `GPGKeyState.retiring`, `generatedSecrets`) — LOW |
   | CEL immutability of natural keys | yes, except `providerNamespace` on CommonSpec kinds (K15) |
   | Duration fields validated | **no** (K14, HIGH) |
   | Enums | `deletionPolicy`, `accountType`, `algorithm`, tracker style. **Missing** on repo/org `visibility` (K16) |
   | Name/owner patterns, maxLength | missing except SSH `title` (K13, LOW) |
   | Scope vs use | ok. GPGKeyState is cluster-scoped by design (named by a CR UID hash) |
   | Prune/delete protection | CRDs ship from the chart's `crds/` (Helm never deletes them). No `helm.sh/resource-policy: keep` and no Argo `Prune=false,Delete=false` annotation in case another tool applies them. Highest stake is GPGKeyState (the trust root, F9) — LOW |
   | Print columns | only SSH. Others show no Ready/RemoteID (LOW) |
   | CEL with optional field | `ForgejoWebhook`/`ForgejoLabel` rules use `self.repository == oldSelf.repository` while `repository` is optional. A spec edit to an org-level hook or label may fail with "no such key". PLAUSIBLE LOW; no live instance |
8. **Client (`internal/forgejo/client.go`) (LOW, except as noted):**
   - It retries non-idempotent POSTs (root of K10).
   - A new client per reconcile makes the rate limiter (`minInterval`) per-pass only.
   - Transport errors collapse to `"Forgejo API request failed"`, losing timeout vs DNS vs refused. Error redaction itself is correct and tested.
   - Retry-After is uncapped (K18).
9. **Test coverage:**
   - envtest exists only for GPG (`gpgkey_envtest_test.go`); every other controller is tested with the fake client, which skips CEL, status subresource and conflict semantics.
   - Untested paths: Organization/Provider reconcilers, the Repo delete and duplicate paths, the K1 namespace-teardown order, the K3 rename, robot password rotation (K9) and token-name collision (K10).
   - The K14 schema hole would have been caught by an envtest that creates a CR with a bad duration.

## Fix first

Ranked as wedges and data loss first, then trust and visibility, then correctness, then
hygiene. Size: S < ½ day, M ≈ 1-2 days.

| # | ID | Sev | Fix | Size |
|---|---|---|---|---|
| 1 | K14 | HIGH | Add a duration `Pattern`/CEL with minimums on `requestTimeout`, `rotation.after` and `gracePeriod`. This also closes K34. Add an envtest case with a bad value. | S |
| 2 | K19 | MED | `ctrl.SetLogger(zap…)`; print `err` before every `os.Exit`. This is a prerequisite for diagnosing everything else. | S |
| 3 | K1 + K2 | HIGH/MED | Restructure deletion: run the delete branch first; Orphan or no-remote-ID releases without a provider; a failed DELETE returns an error and writes status. | M |
| 4 | K3 + K4 (+K33) | HIGH | Uniqueness keyed on provider URL plus remote identity, cluster-wide via an index; deterministic winner; skip Terminating peers; never gate deletion. This updates bead `zmj`. | M |
| 5 | K11 | HIGH | NetworkPolicy egress value for mirror destinations (Cilium `toFQDNs`), plus a reason `EgressBlocked`. Unblocks `fleet-tuner-github` today. | S |
| 6 | K9 | HIGH | PATCH the robot password when the nonce changes; record the applied nonce. | S |
| 7 | K10 + K27 | HIGH/MED | On "token name exists" with no Secret, revoke by name and re-mint. Client: no POST retry. Make scopes and secretName immutable; mint before revoke. | S-M |
| 8 | K26 | HIGH (plausible) | NotFound on the push-mirror delete lookup counts as done. | S |
| 9 | K7 + K12 | MED | Ownership marker required before overwriting or deleting a Secret; refuse to adopt admins or users not created by the operator. | S |
| 10 | K20 | MED | Add the tokenreviews/SAR RBAC; give the ServiceMonitor auth. | S |
| 11 | K5 (+K6, K13) | MED | `allowedNamespaces` on the Provider for all kinds; resolve the robot by provider; escape paths and add a name Pattern. | M |
| 12 | K15, K16 | MED | Add CEL for `providerNamespace`; a `visibility` enum. | S |
| 13 | K25 | MED | Deploy key publicKey change: recreate within budget, or make it immutable; persist the budget in status. | S-M |
| 14 | K8 | MED | Record RemoteID at create time; delete by natural key when it is empty. | S |
| 15 | K31, K24, K28, K29 | MED | Always send the allowlist flag; PATCH mirror interval; implement or remove `prune`; paginate lists. | M |
| 16 | K32, K21, K18, K17 | MED/LOW | Stop resetting GPG conditions; SSH revoke on de-authorization; cap Retry-After and add a reconcile timeout; return errors instead of a fixed 1m. | M |
| 17 | Hygiene | LOW | Patch instead of Update; skip no-op status writes; `listType=map`; `maxItems`; print columns; Secret cache scoping; events.k8s.io recorder. | M |

## Kubebuilder-first refactor plan (requested)

The repo already uses controller-gen for CRDs and deepcopy, but it isn't laid out or
driven the kubebuilder way. Several findings above are structural consequences of that:

- K1, K3 and K8 come from one shared reconcile shape for 14 kinds.
- K20 comes from hand-written RBAC.
- K14 was missed because there's no envtest suite.

The migration, in order, with each step shippable on its own:

1. **Scaffold metadata.**
   - Add a `PROJECT` file (domain `jakeschurch.com`, group `forgejo`, version `v1alpha1`, all 17 kinds) so `kubebuilder create` and `edit` work.
   - Add `config/{rbac,manager,default,samples}` kustomize bases next to the chart, or keep the chart as the only deploy artifact but generate its RBAC (step 2).
2. **RBAC from markers.**
   - Put `+kubebuilder:rbac` markers on each reconciler, e.g. `groups=forgejo.jakeschurch.com,resources=forgejorepositories,verbs=get;list;watch;update;patch`, `.../status,verbs=get;update;patch` and `.../finalizers,verbs=update`.
   - Secrets need `get;list;watch;create;update;delete`; also add tokenreviews and SAR for metrics.
   - `controller-gen rbac:roleName=forgejo-operator` goes into `config/rbac`, and the chart template renders from it; extend the CI `generate:drift` gate to RBAC.
   - This closes K20 and the excess spec verbs.
3. **One controller per Kind, in kubebuilder files.**
   - Split `reconciler.go` into `forgejoprovider_controller.go`, `forgejoorganization_controller.go` and `forgejorepository_controller.go`.
   - Split the 11-way `managedReconciler` type switches (`managed.go` `managedFields`, `reconcile`, `deleteRemote`, `naturalKey`, `listFor`) into one `<kind>_controller.go` per kind.
   - Each kind gets a small `remoteResource` adapter interface (`NaturalKey`, `Find`, `Create`, `Update`, `Delete`, `RemoteID`) driven by one shared, envtested `lifecycle` helper. The helper owns:
     - deletion first, without provider access when there is nothing to delete (K1);
     - an asymmetric ownership check (K3/K4);
     - recording the remote ID at create time (K8);
     - error return semantics (K17).
   - This keeps the code size the same while making each kind's remote semantics explicit and testable.
4. **`cmd/main.go` as scaffolded.**
   - zap logger flags (K19).
   - `--max-concurrent-reconciles`.
   - Cache options (`ByObject` Secret scoping, `TransformStripManagedFields`).
   - A webhook server stub if admission webhooks are later wanted for K5/K7 policy.
   - Log the effective configuration at startup.
5. **API markers.**
   - Add to every type: `+kubebuilder:printcolumn` (Ready, RemoteID, Age); `+kubebuilder:resource:categories=forgejo,shortName=...`; `+listType=map`/`+listMapKey=type` on Conditions; `maxItems` on lists.
   - Duration patterns (K14), enums (K16) and `providerNamespace` CEL (K15).
6. **Test pyramid.**
   - A `suite_test.go` envtest suite (setup-envtest pinned to k8s 1.36) running every reconciler against a fake Forgejo `httptest` server.
   - It covers finalizer flow, namespace-teardown order, rename/duplicate, status subresource, conflicts, idempotency (two passes make no writes) and schema rejection.
   - The existing `TestIntegration*` keeps covering a real Forgejo binary.
7. **Writes.** Use `controllerutil.AddFinalizer`/`RemoveFinalizer` with `client.MergeFrom` patches, `Status().Patch` with a no-op skip, and `controllerutil.CreateOrPatch` for generated Secrets, with an ownership label check (K7).

Suggested ordering: do steps 2, 4 and 5 first (all S, mechanical). Then step 3,
together with fixes #3, #4 and #14, because the shared lifecycle helper *is* those
fixes. Step 6 grows alongside step 3. Filed as an epic (see beads below).

## Checklist scorecard

pass / **fail** / partial / n/a. The columns are the standard's review checklist:

1. Ownership and fencing after Get.
2. No `Requeue:true`, no err with RequeueAfter, no swallowed errors.
3. Watch, don't poll.
4. Mappers keyed or indexed, errors logged.
5. Own status writes don't self-trigger.
6. Cache scoped; leader-only work gated.
7. Conditions, observedGeneration, bounded status, no-op writes skipped.
8. CRD from markers and CI diff; RBAC from markers.
9. Patch not Update; status via the subresource.
10. Bounded waits.
11. envtest covering finalizer, status and conflict paths.

| Controller | 1 Fence | 2 Returns | 3 Watch | 4 Mappers | 5 Self-trigger | 6 Cache/leader | 7 Status | 8 CRD/RBAC | 9 Writes | 10 Waits | 11 envtest |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Provider | n/a | partial (K17) | partial (Secret unwatched) | n/a | pass | partial | partial (no-op writes) | **fail** (K14 duration, RBAC hand) | partial | partial (K18) | **fail** |
| Organization | **fail** (K3/K4) | **fail** (K2) | partial | n/a | pass | partial | partial | partial (K15) | partial | partial | **fail** |
| Repository | **fail** (K3/K4) | **fail** (K2) | partial | n/a | pass | partial | partial | **fail** (K15/K16) | partial | partial | **fail** |
| Team / Membership | **fail** (K3/K4) | partial (K17) | partial | n/a | pass | partial | **fail** (K8) | partial (K15) | partial | partial | **fail** |
| Collaborator / Label / Branch / Tag protection | **fail** (K3/K4) | partial | partial | n/a | pass | partial | partial | partial (K15) | partial | partial | **fail** |
| Webhook | **fail** (K3/K4) | partial | **fail** (secret unwatched) | n/a | pass | partial | partial | partial (K15, CEL optional) | partial | partial | **fail** |
| RobotAccount | **fail** (K12) | partial | partial | n/a | pass | partial | **fail** (K9 drift) | partial | **fail** (K7) | partial | **fail** |
| AccessToken | **fail** (K3) | partial | partial | n/a | pass | partial | **fail** (K10/K27) | partial | **fail** (K7) | partial | **fail** |
| DeployKey | **fail** (K3/K4) | partial | partial | n/a | pass | **fail** (in-memory budget K25) | partial | partial | partial | pass (sleep ≤450ms) | **fail** |
| PushMirror | **fail** (K3/K4) | partial | partial | n/a | pass | partial | **fail** (K24) | partial | partial | **fail** (K11/K18) | **fail** |
| SSHKey | partial (K4; delete exempt from K3) | partial | partial (provider unwatched) | n/a | pass | partial | partial | pass (CEL incl. providerNamespace) | partial | partial | **fail** |
| GPGKey | partial (K33) | partial | pass (Secret and Provider watches, indexed) | partial (errors dropped, F7) | pass | partial (cluster Secret informer) | **fail** (K32) | **fail** (K14) | partial | pass | pass (envtest) |

## LOW findings

K17, K22, K23, K30, K6 and K13 were adversarially verified (2/2). The rest are
**first-pass only and not adversarially verified**, except A12 (topics) and F11
(404 → "account deleted"), which the compiler spot-checked in source. B15 and B16
remain PLAUSIBLE.

| ID | Location | Issue | Fix |
|---|---|---|---|
| K17 | 5 sites, see Cross-cutting 1 | Errors swallowed into a fixed 1m RequeueAfter | Return the error; classify permanent ones |
| K22 | `sshkey.go:197-204` | Any 422 is reported as `KeyInUse` (title clash or bad key misreported) | Re-read and classify |
| K30 | `managed.go:39`, `reconciler.go:220/291/439`, `sshkey.go:69` | Referenced Secrets are not watched; rotation lands up to 10 min late | Indexed Secret watch, as GPG has |
| A11 | `client.go:101-135`, `reconciler.go:187` | POST retried; per-reconcile rate limiter; transport cause stripped | Retry only idempotent methods; cache client per provider |
| A12 | `reconciler.go:375` | `if len(Topics) > 0` means topics can never be cleared; blind PATCH every pass | Always PUT when the field is set (pointer) |
| A13 | `reconciler.go:208` | Provider Ready probes `GET version`, probably unauthenticated, so a bad token shows Ready | Probe `GET user` |
| A14/B13 | `reconciler.go:244, 251, 315, 322`; `managed.go:58, 90`; `sshkey.go:94, 101`; `gpgkey.go:166, 193` | Full `Update` for finalizers (conflicts, spec clobber risk) | `controllerutil` + MergeFrom patch |
| B14/E7 | `managed.go` name compares; `sshkey.go:229` | Case-sensitive login/name compare; false KeyInUse/duplicate | `strings.EqualFold` |
| B15 | CEL on `ForgejoWebhook`/`ForgejoLabel` | `self.repository` on an optional field | `has()`-aware rule |
| B16 | `managed.go:~444` | Repo label lookup may match an org label (unverified) | Filter `is_org`/source |
| C14 | `push_mirror.go:74` | `credentialHash` is unsalted SHA-256 in status | HMAC with a per-CR UID salt |
| D11 | `human_access_token.go:151-154`, `managed.go:320-323` | Secret `Update` replaces labels and annotations set by others | Patch |
| E5/F15 | `sshkey.go:143`, `gpgkey.go:254` | Unverified/unauthorized polls are endless, with no jitter and a status write each time | Jitter; skip no-op writes |
| E8 | `sshkey_types.go:26-28` | `publicKey` has no maxLength/pattern | MaxLength=16384 + pattern |
| E9 | `sshkey.go:89` | Delete is skipped when RemoteID is empty (lost status write) | Look up by fingerprint |
| F6 | `gpgkey.go:100` | Cluster-wide Secret informer (402 Secrets, 59 Mi live) | `ByObject` scope / transform |
| F7 | `gpgkey.go:107-109, 115-117, 132-134` | Mapper List errors return nil without a log | Log |
| F8 | `gpgkey.go:566-572` | The mirror annotation uses nanosecond times, causing an extra Secret write per create | Truncate to seconds |
| F9 | `..._forgejogpgkeystates.yaml` | The trust-root CRD has no `resource-policy: keep`/Argo `Delete=false` | Annotate |
| F10 | `gpgkey.go:84` | `GetEventRecorderFor` is deprecated in v0.24 | `GetEventRecorder` + events.k8s.io RBAC |
| F11 | `gpgkey.go:641-644` | Any 404 from the GPG list counts as "account deleted", so keys are forgotten | Confirm with `GET users/<u>` |
| F12/F13 | `gpgkey.go:173-194`; journal retire | Delete with the provider gone doesn't mention the Orphan escape; a persistent retire DELETE failure blocks later steps | Condition message; per-key retire errors |
| F14 | `gpgkey_types.go:71`, `gpgkeystate_types.go:12` | No `maxItems`; no listType | Markers |
| – | all CRDs | No print columns (except SSH), no `listType=map` on conditions | Markers |

## Refuted / by design

- **Repository delete on a missing remote wedges (first pass): refuted, still holds.** NotFound counts as success (`reconciler.go:309-311`).
- **Managed kinds reach Forgejo before the duplicate check (first pass): refuted, still holds.** The check runs before the remote call (`managed.go:51-62`), but the check itself is the problem (K3).
- **Adopt-then-delete of a pre-existing org or repo: by design.** `api-contract.md:3-4` ("Existing objects are adopted by their natural key"). The Delete-policy hazard is documented, not a bug.
- **Mutable natural-key fields: refuted except `providerNamespace`.** CEL covers providerRef, owner, name, repository and title (K15 is the remaining gap).
- **Lost status write after a remote create duplicates webhooks, labels or protections: refuted.** All eight generic kinds find and adopt by natural key on the next pass, unless K29 pagination applies.
- **Credentials leak through error messages or condition text: refuted.** `client.go:137-141` strips the URL, body and headers, and tests assert it.
- **GPG crash/replay (journal ↔ Secret ↔ remote write order): refuted.** Every intermediate state recovers, as the contract describes. The 64-key cap wedge is documented.
- **Push-mirror credential leaks through redirects: refuted.** Go strips `Authorization` on a cross-host redirect.
- **Deploy-key list pagination: refuted.** `findDeployKey` paginates (`managed.go:803-839`).
- **Deploy-key `sleep` in reconcile is unbounded: refuted.** It is at most about 450ms and honours ctx.
- **SSH GET-then-DELETE race hits the wrong key: refuted.** IDs aren't reused, and the fingerprint is immutable.
- **"Even born-Orphan CRs wedge" (part of K1): refuted.** CRs created with Orphan get no finalizer. The wedge needs Delete, or a Delete→Orphan flip.
- **CRD drift between markers, repo and live cluster: refuted.** Regen is clean, all 17 live schemas match, and CI has a `generate:drift` gate.
- **A Watches target outside the cache namespaces: n/a.** The cache is cluster-wide.

## Delta vs first pass

| First-pass item | This audit |
|---|---|
| HIGH: provider-scope duplicate ownership (zmj) | **Confirmed** (K4), 2/2 verifiers. The scope is wider: the same key also falsely flags same-namespace CRs on different providers, and SSH double-adopts by fingerprint. Merged with the new K3 (symmetric check deadlocks deletion). |
| "No other HIGH/MED survived adversarial review" | **Refuted.** Six new confirmed HIGHs (K1, K3, K9, K10, K11, K14) besides K4, and 17 confirmed MEDs. |
| "Return paths use errors or bounded RequeueAfter" | **Partly refuted.** Errors are returned as `nil` (K17). Org/Repo failed DELETE has no requeue at all (K2). |
| "Mapper list failures return no requests without logging; no persistent failure" | **Confirmed as LOW** (F7). |
| "Full Status().Update / Update, avoidable API traffic, no conflict storm" | **Confirmed as LOW.** Quantified at about 1.6k status writes/h. |
| "RBAC broad Secret CRUD, review separately" | **Expanded.** Missing tokenreviews/SAR (K20, MED, live); excess CR create/delete verbs; no markers. |
| "CRD status subresources present; no uncontrolled list growth" | **Partly refuted.** Duration fields unvalidated (K14 HIGH, reproduced); no visibility enum (K16); providerNamespace mutable (K15); no `maxItems`/`listType`. |
| "Effective manager config not logged" | **Worse.** No logger at all; every controller-runtime log is discarded (K19, live). |
| "Did not run tests or inspect live cluster" | Live evidence for K11, K19, K20 and K32; envtest repro for K14. |
| Refuted: repo delete on missing remote | Still refuted. |
| Refuted: managed reaches Forgejo before duplicate check | Still refuted (but see K3). |
| **New, not in first pass** | K1, K2, K3, K5-K16, K18-K34, the CRD table and the kubebuilder plan. |

## Beads

Issues are filed for each CONFIRMED HIGH/MED; PLAUSIBLE items (K6, K18, K26, K29, K34)
get none. All IDs carry the `forgejo-operator-work-` prefix. HIGH is P1; MED is P2.

| Finding | Bead | Finding | Bead | Finding | Bead |
|---|---|---|---|---|---|
| K1 | `cy5` | K9 | `z01` | K20 | `hnw` |
| K2 | `zjx` | K10 | `xr0` | K21 | `w0r` |
| K3 | `0t6` | K11 | `y2l` | K24 | `1m6` |
| K4 | `zmj` (existing; notes updated, now depends on `0t6`) | K12 | `al0` | K25 | `jat` |
| K5 | `9z4` | K14 | `x5m` | K27 | `6jy` |
| K7 | `9us` | K15 | `6ny` | K28 | `bi0` |
| K8 | `haf` | K16 | `2ex` | K31 | `1sz` |
| – | – | K19 | `qgb` | K32 | `qq6` |
| – | – | – | – | K33 | `1dx` |

The kubebuilder-first refactor epic is `3fu`.

## Not covered

- No Forgejo source was available. Server-side behaviour is from memory:
  - page-size caps (K29);
  - 422/400 causes (K10, K12, K22);
  - `remote_address` normalisation (K24);
  - branch-protection PATCH semantics (K31).
- No mutation of the cluster or Forgejo, and no `go test` run of the repo suite. One out-of-repo envtest repro was run (K14).
- Homelab-side RBAC (who can write these CRs) was taken from `api-contract.md` and the live ClusterRole listing, not exhaustively enumerated.
- Webhook delivery and remote content (hook secrets) were not inspected.
