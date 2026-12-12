# API contract

Every managed resource has a mandatory `providerRef`. Provider (`providerRef` and
`providerNamespace`), owner, and remote name fields are immutable. Existing objects are adopted by their natural
key and declared fields are authoritative; unspecified remote fields and child
objects are preserved. Collections are pruned only with `prune: true`: a
`ForgejoTeam` then removes repositories missing from `spec.repositories` (unless
`includesAllRepositories`), and a `ForgejoMembership` with at least one declared
team removes the user from the organization's other teams, except `Owners`,
which is never pruned (it would demote an organization owner). Names compare
case-insensitively.

`deletionPolicy` defaults to `Orphan`. `Delete` adds a finalizer and removes the
remote object before generated Secrets. Orphaning retains generated Secrets.
Deletion is decided before any provider access: an `Orphan` object, or a
`Delete` object with no recorded `status.remoteID` (push mirrors excepted, they
are found by destination URL), releases its finalizer without a provider. A
`Delete` object whose provider, token Secret or authorization is unusable keeps
its finalizer, reports `Ready=False, reason=ProviderUnavailable` and retries with
backoff; set `deletionPolicy: Orphan` to release it without deleting remotely.

A `ForgejoWebhook` adopts a single exact URL match in the declared repository
or organization after a successful PATCH. Once the CR records an ID, the ID
and URL must agree before updates or deletion. Duplicate matches, a reused ID
pointing elsewhere or a replacement hook at the same URL stop reconciliation.
Resolve the conflict in Forgejo or orphan the CR and review the intended hook
before declaring it again. When both the ID and URL are absent, a live CR
creates a hook and a terminating CR treats cleanup as complete.

To retire a webhook, set `active: false` and `deletionPolicy: Delete` on its
existing CR. Before pruning, check Ready for that generation, the remote-delete
finalizer and the inactive hook at the expected ID and URL. To reverse course
before pruning, restore `active: true` and `deletionPolicy: Orphan`. An existing
finalizer then releases on deletion without removing the hook. After pruning,
reapplying the CR can create a new hook with a new ID.

Two CRs of one kind that declare the same remote object do not both manage it,
in any namespace. The remote object is identified by the provider's `spec.url`
(scheme and host lowercased, trailing slash dropped) plus the natural key, so
two providers pointing at one instance share claims and the provider's name
does not matter. A claim that has recorded `status.remoteID` outranks one that
never reconciled; among those, the oldest live claim (`creationTimestamp`, then
namespace and name) reconciles; newer claims report `Ready=False` ("already claimed by")
until it goes. Only a live peer counts: one that is not terminating, whose
provider can be read and authorizes it (`allowedNamespaces`, or for
`ForgejoSSHKey` the `sshKeys` policy). A `Delete` CR being deleted while such a
peer still declares its remote object releases its finalizer **without**
deleting it, because the peer will adopt it. A peer that can never act (unreadable
or unauthorized provider) neither wins a claim nor blocks a delete or an SSH
key revocation. This makes a GitOps rename (new CR created, old one pruned) safe.
One Forgejo instance reachable under two URLs (for example the in-cluster Service
and the public host) is two identities to this check and is not detected: point
every provider for one instance at the same `spec.url`.
Generated values are stable and rotate only when `rotationNonce` changes.
Every generated Secret carries the `forgejo.jakeschurch.com/rotation-nonce`
annotation, which marks it as the operator's, and `forgejo.jakeschurch.com/owner:
<Kind>/<name>` naming the CR (same namespace) it was generated for. An existing
Secret of the same name without the marker, or owned by another CR, is never
overwritten (the CR reports `SecretNotOwned`) and never deleted by this CR. A
marked Secret without an owner predates the owner annotation; the first CR that
reconciles it claims it and stamps the annotation.

`ForgejoProvider.spec.requestTimeout` is a Go duration the apiserver validates
(at most `5m`; unset or `0s` means 15s).

`visibility` is an enum: `public` or `private` on a repository, and also `limited`
on an organization. Other spellings (`Private`) are rejected rather than treated as
public.

Status exposes remote ID, observed generation, generated Secret references,
last reconciliation time, and `Ready`, `Synced`, and `Degraded` conditions.
`status.remoteID` is recorded as soon as the remote object is known to exist,
even when a later step of the same pass fails, because deletion is gated on it.
Credentials are never copied to specs, status, events, or logs.

The operator watches all namespaces, but all Secret references are resolved in
the custom resource's namespace.

**Staged (K5):** this release accepts `spec.allowedNamespaces` but does not
enforce it yet, so providers can list their tenant namespaces first. The next
release enforces it as follows.

**BREAKING (K5, next release):** a CR that names a provider in another namespace
(`spec.providerNamespace`) is refused with `Ready=False,
reason=ProviderNotAuthorized`, and makes no Forgejo request, unless that
provider lists the CR's namespace in `spec.allowedNamespaces` (exact names, no
wildcards). The provider's own namespace is always allowed. This applies to
organizations, repositories and every kind with `providerNamespace`;
`ForgejoSSHKey` and `ForgejoGPGKey` keep their own `sshKeys`/`gpgKeys`
allowlists, and human access tokens must share the provider's namespace. A
refused CR with `deletionPolicy: Delete` keeps its finalizer on deletion
(`ProviderUnavailable`); `Orphan` releases. A CR its provider does not authorize
never wins a claim and does not count as a peer that declares the remote object,
so it cannot keep a `Delete` CR from deleting it. Before enforcing, live CRs in
`argo`, `argocd`, `backstage` and `fleet-tuner` reference `providerNamespace:
forgejo`, so the `forgejo/code-jakeschurch` provider needs
`allowedNamespaces: [argo, argocd, backstage, fleet-tuner]`.

## User signing keys

2026-11-11: `ForgejoGPGKey` manages an OpenPGP signing key for an existing user.
It uses the referenced provider's **site administrator API token** with
`Sudo: <user>` on Forgejo 17's `/user/emails` and `/user/gpg_keys` routes.
The token needs user/email and GPG-key permissions. 2026-11-11: the provider
must explicitly authorize exact logins in `spec.gpgKeys.allowedUsers`; unset or
empty disables this feature. A CR must share the provider's namespace unless its
namespace is explicitly listed in `spec.gpgKeys.allowedNamespaces` (no wildcards).
Site administrator targets are always refused, even when allowlisted, before
reading emails or key material. Protect provider writes as credential policy.
The output Secret always lives beside the CR. For the example below, set the
provider policy to `gpgKeys: {allowedUsers: [renovate], allowedNamespaces: [argo]}`.

```yaml
apiVersion: forgejo.jakeschurch.com/v1alpha1
kind: ForgejoGPGKey
metadata:
  name: renovate
  namespace: argo
spec:
  providerRef: code-jakeschurch
  providerNamespace: forgejo
  user: renovate
  identity:
    name: Renovate
    email: renovate@localhost.invalid
  algorithm: ed25519
  deletionPolicy: Orphan
  secretRef:
    name: renovate-signing-key
    keys:
      privateKey: privateKey
      publicKey: publicKey
      keyID: keyID
      fingerprint: fingerprint
  rotation:
    after: 2160h
    gracePeriod: 336h
```

The identity email must be an activated address on that account. The operator
checks it before generation or registration and reports `EmailVerified=False`
on failure. It never activates or edits account emails. Provider, user, identity,
algorithm and Secret coordinates are immutable. The default `ed25519` produces
a v4 EdDSA signing key and cv25519 encryption subkey; `rsa4096` is also supported.

An absent Secret is generated in-process using ProtonMail/go-crypto, and the
public key is registered before the consumer Secret is created (also after
Secret loss). The four output keys default as shown; the exports are ASCII
armored. Existing Secrets must already be controlled by this CR and match the active or
staged fingerprint recorded when the operator generated the key. Owner references
alone never prove ownership: they can be forged by any Secret creator. An empty
minting journal with an existing Secret is refused, even with a matching owner.
A replaced private key raises `KeyRegistered=False`, reason `SecretTampered`, and
a warning event without key material. The registered key is retained. Recovery:
delete the tampered Secret; the operator generates and registers a fresh key and
retires the previous proven key after grace.
Only the public key is sent to Forgejo. Missing remote keys are re-registered
without changing private material. Deleting a key in the Forgejo UI is therefore
not revocation: delete its Kubernetes Secret to generate a replacement, or delete
the CR with `deletionPolicy: Delete` to remove all its managed public keys. Status mirrors `keyID`, `fingerprint`,
`KeyRegistered`, `EmailVerified` and the live public key IDs for humans. It never
authorizes registration, rotation or deletion.

Omit `rotation.after` to disable automatic rotation. Both are Go durations
the apiserver validates (`after` at least `1h`, `gracePeriod` at least `1m`; `90d`
is rejected, write `2160h`); the grace defaults to 24h. A pending private key is persisted under the
reserved `forgejoPendingPrivateKey` data key before registration; promotion
atomically replaces the four outputs. The protected state stores the rotation
clock and retirement deadlines **before** promotion. The
`forgejo.jakeschurch.com/gpg-state` Secret annotation is a display mirror only;
edits, malformed JSON and unknown IDs are ignored and repaired. Restarts replay
this transaction without resetting grace.
Rotation waits for previous retirement before producing another candidate.
Consumers should reference only `privateKey`, rather than mount the entire
Secret or use `envFrom`, which also exposes the staged private key.
Secret/provider events wake reconciliation; remote drift and time deadlines
are checked at most every ten minutes (one-minute retry on errors).

Consumers using environment variables need a new pod to read the rotated key.
Set grace longer than any outstanding signing run or queued head: removing an
old public key also ends Forgejo verification of its historical signatures.
Secret loss generates a replacement and retires keys from the durable journal.
2026-11-11: public minting fingerprints, current/pending IDs, rotation clock,
retirement deadlines and the deauthorization debounce are persisted in the
cluster-scoped `ForgejoGPGKeyState` CRD (`forgejo.jakeschurch.com/v1alpha1`), named
`forgejo-gpg-<sha256(CR UID)>`. An empty record is reserved only after provider
policy authorizes the namespace and user and the account is confirmed non-admin.
The old ConfigMap journal is unused and has no migration path: this feature is
unreleased. State contains no private material and is read directly from the API,
with resource-version conflicts preventing stale updates.

**Write access to `forgejogpgkeystates` is administrator-equivalent for this
feature.** A writer can forge minting provenance; source annotations do not
identify the writer. RBAC on this CRD is the trust root. Treat write access to
Argo CD Applications/AppProjects, kro ResourceGraphDefinitions (RGDs), and
MutatingWebhookConfigurations as administrator-equivalent too: these can direct
privileged controllers or mutate the operator's state writes. Do not grant these
paths to untrusted tenants, reflectors or workload controllers. The chart binds
a dedicated, unaggregated state ClusterRole only to the operator ServiceAccount;
namespace Secret/ConfigMap permissions alone cannot write state. This binding
does not restrict pre-existing wildcard grants or privileged deputies.

The homelab RBAC audit on 2026-11-11 identified these trusted paths:

- Direct state writers: cluster administrators (including `system:masters` and
  `helm-cilium`), `argocd-application-controller`, kro, `argocd-server` (patch),
  the storage-version migrator and generic garbage collector.
- Argo CD deputies: Application patchers `nix-build-workflow`,
  `argocd-tag-updater` and `argocd-notifications-controller`, and pushers to
  `foundry-labs/foundrybox:main` through `external-repo-roots`. The `cluster-apps`
  and `default` AppProjects allow `sourceRepos: ['*']` and all cluster resources.
  These deputy paths are inferred from permissions, not exercised against live
  resources. Follow-up `margo-0u0.117` scopes patchers to named Applications and
  restricts repository sources; it is linked to `margo-0u0.96`.
- MutatingWebhookConfiguration writers: `cert-manager-cainjector`, cnpg, kyverno,
  vpa and `argocd-server` (patch).

These principals are already administrator-equivalent in this deployment,
including paths to the provider administrator token. Audit these direct and
indirect grants when deploying; the chart does not narrow them.

Kubernetes disallows a namespaced owner for a cluster-scoped resource. State
therefore binds the source CR's UID, namespace and name through checked
annotations. Reads refuse any owner reference, mismatched binding, deletion in
progress, or state more than five seconds older than the CR. The clock tolerance
allows small apiserver skew. State is independent of the operator namespace, so
moving the deployment preserves provenance. These checks are defense in depth;
RBAC remains authoritative. `POD_NAMESPACE` identifies the deployment and is
injected by the chart. If it is empty, only the GPG controller is disabled with a
log message; other controllers still start.

Both deletion policies use a finalizer to delete cluster-scoped state before
releasing the CR. For uninstall, keep the operator running while deleting
ForgejoGPGKey CRs or their namespaces, and wait for their finalizers to finish
before removing the operator, its RBAC, or the CRDs. This order also applies to
`Orphan`, which still needs the operator to remove local state. Keep provider
credentials available until `Delete` cleanup completes.
Back up state with cluster resources while the CR exists.
Losing a record fails closed for an existing Secret, rather than adopting it.
Delete the Secret to mint a replacement, and clean up any unproven remote keys
manually. Status wipes recover from protected current/pending and
not-yet-removed IDs, never from tenant annotations or historical removed keys.
Unknown mirror IDs produce a warning and are filtered without blocking normal
reconciliation. Confirmed remote retirement prunes fingerprints; minting is
capped at eight non-retiring fingerprints and 64 total fingerprints, including
retiring keys. Secret-loss recovery can retain more than eight total fingerprints
during grace, but reaching 64 blocks replacement minting until confirmed remote
retirement frees capacity; it never shortens grace. Lost pending
material is removed remotely before another mint, so repeated publication
failures do not accumulate fingerprints.
`deletionPolicy` defaults to `Orphan`: remote public keys are retained and
Kubernetes garbage collects the owned Secret. Its finalizer only deletes local
state and requires no provider access. `Delete` removes only this CR's proven
journaled keys and holds its finalizer on API failures. Removing a
user/namespace from the provider allowlist, disabling GPG management, or promoting
the target to administrator revokes its journaled keys even with `Orphan` policy.
Policy removal must persist across two consecutive unauthorized observations at
least 60 seconds apart before revocation. An authorized or indeterminate
observation resets the persisted debounce; retries occur after one minute.
Confirmed administrator promotion revokes immediately. A transient policy blip
therefore pauses management without immediately losing signature verification.
Revocation and `Delete` cleanup bypass creation authorization and never touch
unproven keys. A missing or refused journal proves no IDs: revocation is a safe
no-op, and deletion removes state and releases the finalizer without a provider. Switch to
`Orphan` to release deletion without a provider when proven remote keys remain.
`prune` and `rotationNonce` do not apply.

API references: [Forgejo 17 Sudo routing](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/routers/api/v1/api.go),
[user GPG operations](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/routers/api/v1/user/gpg_key.go),
and [activated email listing](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/routers/api/v1/user/email.go).

## User SSH keys (signing)

2026-11-21: `ForgejoSSHKey` declares an existing user's SSH public key, such as
the key they sign commits with (`git config gpg.format ssh`). Forgejo marks an
SSH-signed commit Verified only when the key is on the committer's account with
`verified=true` and the committer email is an activated address of that account.
The operator never holds the private key: it registers the public half and
mirrors Forgejo's `verified` flag into `status.verified` and a `Verified`
condition.

Authorization mirrors `ForgejoGPGKey`: the provider must list the exact login in
`spec.sshKeys.allowedUsers`; a CR outside the provider's namespace also needs
its namespace in `spec.sshKeys.allowedNamespaces`; site administrator targets
are always refused. Forgejo has no signing-only key type, so a registered key
also authenticates git-over-SSH as that user: treat this policy as credential
policy. Registration uses the provider's admin token with `Sudo: <user>` on
`POST /user/keys` (the token needs user write scope). Lookups use
`GET /users/{user}/keys?fingerprint=` because `/user/keys?fingerprint=` ignores
the owner and would match another account's key.

The key is matched by fingerprint and adopted if present, whatever its title;
it is never deleted and recreated, because a new key row is unverified.
`spec.publicKey`, `spec.user` and `spec.providerRef` are immutable. A
fingerprint Forgejo already holds for another account or as a deploy key
reports `Ready=False, reason=KeyInUse`. `deletionPolicy` defaults to `Orphan`;
`Delete` removes only the recorded key while it still carries the fingerprint.
That removal only reduces access, so it needs the provider but not current
`sshKeys` authorization.

Withdrawing authorization withdraws the key, as for GPG keys, whatever the
`deletionPolicy`. When the provider no longer lists the user in
`sshKeys.allowedUsers` (or the CR's namespace in `sshKeys.allowedNamespaces`),
the first such observation is recorded in `status.unauthorizedSince`; a second
one at least 60 seconds later deletes the recorded key (only the key with
`status.remoteID` that still carries the declared fingerprint, and not while a
live peer CR that the `sshKeys` policy authorizes declares it) and clears `status.remoteID`. Promotion of the user to site administrator deletes it at
once. An authorized or indeterminate observation (for example a failed API
call) resets the debounce. This also removes a key the user had registered
before the CR adopted it, and its ownership proof is lost with it.

```yaml
apiVersion: forgejo.jakeschurch.com/v1alpha1
kind: ForgejoSSHKey
metadata:
  name: jake-signing
  namespace: forgejo
spec:
  providerRef: code-jakeschurch
  user: jake
  title: git signing key
  publicKey: ssh-ed25519 AAAA... git signing key
  deletionPolicy: Orphan
```

### Ownership proof (one time, by the key owner)

Forgejo 17 sets `verified` only through the web settings form (`verify_ssh`):
the owner signs a token that changes every minute, with the namespace set to
Forgejo's `DOMAIN`. There is no API route, and the operator has neither the
private key nor a web session as the user, so this step cannot be declarative.
Until it is done the CR reports `Verified=False, reason=OwnershipProofRequired`
and `status.verificationURL`, and is re-checked every two minutes:

1. Signed in to Forgejo as the user, open `status.verificationURL`
   (`<externalURL>/user/settings/keys?verify_ssh=<fingerprint>`).
2. Sign the token the page shows, with the key in your agent:
   `echo -n '<token>' | ssh-keygen -Y sign -n <DOMAIN> -f <(echo '<publicKey>')`
   (the page prints this command with the right `DOMAIN`).
3. Paste the armored signature and submit, within about a minute.

The proof survives operator restarts and reconciles; it is lost only if the key
is removed from the account. Forgejo verifies commit signatures when they are
displayed, so commits already pushed show as Verified afterwards. Forgejo before
17 does not report `verified` over the API; the condition is then
`Unknown, reason=VerificationNotReported`.

## Push mirrors

Before creating a push mirror or rotating its credential, the operator reads the
advertised refs of the destination URL (for example `https://github.com/...`) from
the operator pod. The pod therefore needs egress to the destination; otherwise the
mirror stays `Ready=False` with reason `DestinationRefsUnreadable`. The chart's
NetworkPolicy allows this through `networkPolicy.mirrorEgress` (default enabled):
TCP `ports` (default 443) to `0.0.0.0/0` except RFC1918, `100.64.0.0/10`,
`169.254.0.0/16` and any extra CIDRs in `networkPolicy.mirrorEgress.except`. The
trade-off is that the pod can reach any public host on those ports; in-cluster
egress stays closed. Add your pod and service CIDRs to `except` when they are not
RFC1918. Disable the value and allow specific destinations yourself to lock down.

## Deploy keys

A `ForgejoDeployKey` is identified by `owner`, `repository` and `title`, and its
`publicKeySecretRef` (which Secret and key hold the public key) is immutable. The
operator refuses to swap the key behind an existing title ("adopted deploy key
differs"), so a replacement key needs a new `ForgejoDeployKey` (new title and Secret
reference); delete the old resource to de-authorize the old key. The reference is
frozen, but the schema cannot see the Secret's contents: rewriting the public key
inside the same Secret is still refused by the controller, not by the apiserver.

## Repository merge detection

`ForgejoRepository.spec.website` sets the homepage link in the repository header.
`externalWikiURL` makes the Wiki tab link to external docs. `externalTracker.url`
makes the Issues tab link to an external tracker. To link issue references, set
`externalTracker.urlFormat` with Forgejo's `{user}`, `{repo}`, and `{index}`
placeholders and choose `style` (`numeric`, `alphanumeric`, or `regexp`). The
`regexp` style uses `regexpPattern` to match issue IDs.

Omit a setting to leave it unmanaged. Set `website: ""` to remove the homepage
link. Set `externalWikiURL: ""` or `externalTracker: {url: ""}` to restore the
built-in tab. A declared external tab takes precedence over the corresponding
`features.wiki` or `features.issues` value.

`ForgejoRepository.spec.allowManualMerge` permits Forgejo's native API to record
an already-landed Git merge. `autodetectManualMerge` enables Forgejo's own detection
when a push includes a pull request's commits. Git-based merge queues should set
both to `true`; no queue-specific merge detection is implemented by the operator.

These optional booleans preserve remote settings when omitted. Explicit `false`
disables the corresponding setting. Settings are reconciled on initial creation
as well as adoption, and normal repository drift reconciliation restores them.

## Access tokens for human users

`ForgejoAccessToken` mints for a managed robot by default. Minting for an
existing person needs both halves below; a `username` typo on a robot CR only
ever produces the robot error.

- The CR sets `accountType: Human` (immutable).
- The CR's provider sets `humanAccessTokens`, listing the exact username in
  `allowedUsernames` and naming a Secret with `username` and `password` keys for
  a site administrator in `adminCredentialsSecretRef`.

The CR must be in the provider's namespace, so `providerNamespace` cannot extend
this to other namespaces. The allowlist is only a boundary if those who can create
these CRs cannot edit the provider; grant the two separately. Scopes are not
limited beyond requiring at least one.

Forgejo requires password authentication on `POST /users/{username}/tokens` and
`DELETE /users/{username}/tokens/{id}`. An admin API token is rejected even with
`Sudo`, so the provider token cannot be used. The operator reads the administrator
password and never changes any account: it only creates and deletes tokens.
Forgejo also refuses that administrator's password while the account has TOTP
enrolled (401, on every request), and the operator cannot supply a one-time code,
so `adminCredentialsSecretRef` must name an administrator without TOTP. TOTP on the
person being minted for does not matter.

A rotation (`rotationNonce` change) or `deletionPolicy: Delete` removes only the
token id this CR recorded in `status.remoteID`, never a token matched by name. If
the name is already used on the account, creation fails and the CR reports it until
that token is removed in Forgejo. Removing a username from the allowlist degrades
the CR but neither revokes the token nor deletes its Secret. An existing Secret
without the operator's rotation annotation is refused rather than overwritten.

## Robot accounts

`ForgejoRobotAccount` creates the user with the password in its generated Secret.
Whenever that Secret is regenerated (a `rotationNonce` change, or the Secret was
deleted) the new password is pushed with `PATCH admin/users/{username}`; the
Secret's `forgejo.jakeschurch.com/password-applied` annotation records the
password Forgejo holds, so an applied password costs no request. A site
administrator's password is never changed: a site administrator is never adopted
(`Ready=False`, reason `AdoptionRefused`).

An existing non-administrator user is adopted read-only: its password is pushed
only when the operator created the user (`status.createdUser`), or when the CR
sets `spec.managePassword: true`. That field is credential policy: it lets the
operator reset that Forgejo user's password to the Secret's value. Robots created
before provenance was recorded need it to get rotation sync. Anyone who can write
a `ForgejoRobotAccount` can also set it, so RBAC on who may write robot CRs is
what keeps a tenant off another user's account. Without it, an adopted user's Secret password is never
sent and may not authenticate.

An existing non-administrator user is adopted, but only a user the operator
created (`status.createdUser`) is deleted under `deletionPolicy: Delete`. Deleting
the CR of an adopted user, or of a robot created before provenance was recorded,
releases the finalizer and orphans the user.

For both account types, `scopes` and `secretName` are immutable: the token is
minted once with them and never re-converged, so an edit would report Ready while
the live token kept the old scopes. To change either, create a new
`ForgejoAccessToken` (and delete the old one). A rotation (`rotationNonce` change)
revokes the current token before minting its replacement, because Forgejo rejects a
second token with the same name. If the mint then fails, consumers hold a revoked
token until a later reconcile succeeds; that outage window remains.

## Access tokens for robots

The same endpoints authenticate as the robot, with the password Secret of the
`ForgejoRobotAccount` whose `username` matches; the provider token is refused here
too. A rotation or `deletionPolicy: Delete` revokes the robot's token named
`spec.name`, since the operator owns that account. The name is resolved to an id by
listing the account's tokens, because Forgejo reads a numeric path segment as an id.
If the name is already used but no Secret holds that token's value (the Secret was
deleted, or a mint response was lost), Forgejo's 400 is answered by revoking that
token and minting once more. The API client never retries a `POST`.

`deletionPolicy: Delete` needs that password to be available. If the account no
longer exists its tokens are gone and deletion succeeds. Otherwise, without a usable
password (the robot CR or its Secret was removed, and the account was orphaned), the
CR stays `Degraded` and retries; set `deletionPolicy: Orphan` to keep the token and
let it go.

## Branch protections

The push allowlist is managed only when the spec declares it. With
`pushAllowlistUsers` absent and `pushAllowlistDeployKeys` unset, the allowlist
fields are not sent and an allowlist set by hand in Forgejo stays as it is.
Otherwise `pushAllowlistUsers` and `pushAllowlistDeployKeys` are authoritative:
an explicit `pushAllowlistUsers: []` is sent as `enable_push_whitelist: false`
with no users and switches a previously declared (or hand-set) allowlist off.
Removing the field instead of setting `[]` leaves the last allowlist in force.

`unprotectedFilePatterns` accepts semicolon-separated Forgejo globs. Every
repository writer, including a write deploy key, can push matching files even
when `enablePush` is false. Use exact paths and review all writers before
granting exceptions. Omit the field to preserve existing exceptions or set
it to `""` to clear them.

`enableMerge` controls Forgejo's merge allowlist. Set `mergeAllowlistUsers`
to manage its user entries. Omission preserves those entries and `[]` clears
them. Check existing team grants separately because this field only manages
users.

## Push mirrors

Forgejo has no API to edit a push mirror (only create, read, delete and sync), so
`interval` and `syncOnCommit` are immutable; to change them, delete the mirror and
recreate the resource. A mirror is identified by the `remote_name` recorded in
`status.remoteID`, falling back to an exact `destinationURL` match.
