package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const finalizer = "forgejo.jakeschurch.com/remote-delete"

type Reconciler struct {
	client.Client
	// Transport overrides the HTTP transport used for provider clients. It is
	// a test seam: production leaves it nil and gets the default transport.
	Transport http.RoundTripper
}

// ensureUniqueOwner fences the remote object to one CR cluster-wide. A claim
// with a recorded remote ID wins over one without; then the oldest live claim
// (creationTimestamp, then namespace and name) wins; the others wait. Only the winner reconciles, so only it records a remote ID.
// Only peers that can act (their provider is readable and authorizes them)
// are counted at all.
func (r *Reconciler) ensureUniqueOwner(
	ctx context.Context,
	object client.Object,
) error {
	peers, err := r.claimPeers(ctx, object)
	if err != nil {
		return err
	}

	for _, peer := range peers {
		if outranks(peer, object) {
			return fmt.Errorf(
				"remote natural key %q is already claimed by %s/%s",
				naturalKey(object), peer.GetNamespace(), peer.GetName(),
			)
		}
	}

	return nil
}

// claimPeers returns the other live (not terminating) objects of object's
// kind, in any namespace, that declare the same remote object: the same
// natural key on a provider with the same URL. A peer whose provider is
// unreadable or does not authorize it can never adopt the object, so it is
// not a peer: it neither wins a claim nor blocks a delete or revocation.
func (r *Reconciler) claimPeers(
	ctx context.Context,
	object client.Object,
) ([]client.Object, error) {
	list := listFor(object)
	if list == nil {
		return nil, nil
	}

	if err := r.List(ctx, list); err != nil {
		return nil, fmt.Errorf("list duplicate owners: %w", err)
	}

	items, err := apimeta.ExtractList(list)
	if err != nil {
		return nil, fmt.Errorf("inspect duplicate owners: %w", err)
	}

	providers := map[types.NamespacedName]*forgev1.ForgejoProvider{}
	// Own authorization is not required: an unauthorized CR still revokes
	// or deletes what it registered, and must see authorized peers.
	key, ownURL := naturalKey(object), ""
	if provider := r.cachedProvider(ctx, providers, object); provider != nil {
		ownURL = normalizeURL(provider.Spec.URL)
	}

	var peers []client.Object

	for _, item := range items {
		other, ok := item.(client.Object)

		isSelf := ok && other.GetNamespace() == object.GetNamespace() &&
			other.GetName() == object.GetName()
		if !ok || isSelf {
			continue
		}

		isLive := other.GetDeletionTimestamp().IsZero()
		if !isLive || naturalKey(other) != key {
			continue
		}

		otherURL := r.providerURL(ctx, providers, other)
		if otherURL != "" && otherURL == ownURL {
			peers = append(peers, other)
		}
	}

	return peers, nil
}

// providerURL returns the normalized URL of object's provider, or "" when it
// cannot be read or does not authorize object. providers caches reads.
func (r *Reconciler) providerURL(
	ctx context.Context,
	providers map[types.NamespacedName]*forgev1.ForgejoProvider,
	object client.Object,
) string {
	provider := r.cachedProvider(ctx, providers, object)
	if provider == nil {
		return ""
	}

	// A CR its provider does not authorize cannot act, so it never claims.
	// SSH keys are authorized by the provider's own sshKeys policy.
	isAuthorized := providerAllows(provider, object)
	if key, isSSH := object.(*forgev1.ForgejoSSHKey); isSSH {
		isAuthorized = sshPolicyAllows(provider, key)
	}

	if !isAuthorized {
		return ""
	}

	return normalizeURL(provider.Spec.URL)
}

// cachedProvider reads object's provider, or returns nil when it cannot be
// read. providers caches reads.
func (r *Reconciler) cachedProvider(
	ctx context.Context,
	providers map[types.NamespacedName]*forgev1.ForgejoProvider,
	object client.Object,
) *forgev1.ForgejoProvider {
	ref := providerRefOf(object)

	provider, ok := providers[ref]
	if !ok {
		provider = &forgev1.ForgejoProvider{}
		if err := r.Get(ctx, ref, provider); err != nil {
			provider = nil
		}

		providers[ref] = provider
	}

	return provider
}

// normalizeURL lowercases scheme and host and drops trailing slashes, so two
// spellings of one Forgejo instance compare equal.
func normalizeURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.ToLower(strings.TrimRight(raw, "/"))
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimRight(parsed.Path, "/")

	return parsed.String()
}

// providerRefOf returns the ForgejoProvider object refers to.
func providerRefOf(object client.Object) types.NamespacedName {
	if key, ok := object.(*forgev1.ForgejoSSHKey); ok {
		return types.NamespacedName{
			Namespace: sshProviderNS(key), Name: key.Spec.ProviderRef,
		}
	}

	spec, _ := managedFields(object)

	switch v := object.(type) {
	case *forgev1.ForgejoOrganization:
		spec = &v.Spec.CommonSpec

	case *forgev1.ForgejoRepository:
		spec = &v.Spec.CommonSpec
	}

	if spec == nil {
		return types.NamespacedName{}
	}

	return types.NamespacedName{
		Namespace: providerNS(object.GetNamespace(), *spec),
		Name:      spec.ProviderRef,
	}
}

// outranks reports whether a's claim precedes b's: deterministic, so exactly
// one of two duplicates proceeds. A claimant that has reconciled (recorded a
// remote ID) outranks one that never has, so an old CR that cannot act (a
// junk token on the right URL) cannot squat the name.
func outranks(a, b client.Object) bool {
	if ar, br := remoteIDOf(a) != "", remoteIDOf(b) != ""; ar != br {
		return ar
	}

	at, bt := a.GetCreationTimestamp(), b.GetCreationTimestamp()
	if !at.Equal(&bt) {
		return at.Before(&bt)
	}

	if a.GetNamespace() != b.GetNamespace() {
		return a.GetNamespace() < b.GetNamespace()
	}

	return a.GetName() < b.GetName()
}

// remoteIDOf returns object's status.remoteID.
func remoteIDOf(object client.Object) string {
	_, status := managedFields(object)

	switch v := object.(type) {
	case *forgev1.ForgejoOrganization:
		status = &v.Status

	case *forgev1.ForgejoRepository:
		status = &v.Status

	case *forgev1.ForgejoSSHKey:
		status = &v.Status.CommonStatus
	}

	if status == nil {
		return ""
	}

	return status.RemoteID
}

func listFor(object client.Object) client.ObjectList {
	switch object.(type) {
	case *forgev1.ForgejoOrganization:
		return &forgev1.ForgejoOrganizationList{}
	case *forgev1.ForgejoRepository:
		return &forgev1.ForgejoRepositoryList{}
	case *forgev1.ForgejoTeam:
		return &forgev1.ForgejoTeamList{}
	case *forgev1.ForgejoMembership:
		return &forgev1.ForgejoMembershipList{}
	case *forgev1.ForgejoRobotAccount:
		return &forgev1.ForgejoRobotAccountList{}
	case *forgev1.ForgejoAccessToken:
		return &forgev1.ForgejoAccessTokenList{}
	case *forgev1.ForgejoCollaborator:
		return &forgev1.ForgejoCollaboratorList{}
	case *forgev1.ForgejoDeployKey:
		return &forgev1.ForgejoDeployKeyList{}
	case *forgev1.ForgejoSSHKey:
		return &forgev1.ForgejoSSHKeyList{}
	case *forgev1.ForgejoWebhook:
		return &forgev1.ForgejoWebhookList{}
	case *forgev1.ForgejoPushMirror:
		return &forgev1.ForgejoPushMirrorList{}
	case *forgev1.ForgejoBranchProtection:
		return &forgev1.ForgejoBranchProtectionList{}
	case *forgev1.ForgejoTagProtection:
		return &forgev1.ForgejoTagProtectionList{}
	case *forgev1.ForgejoLabel:
		return &forgev1.ForgejoLabelList{}
	default:
		return nil
	}
}

// naturalKey is the remote identity of object within its Forgejo instance;
// claims compare it together with the provider URL.
func naturalKey(object client.Object) string {
	switch v := object.(type) {
	case *forgev1.ForgejoOrganization:
		return v.Spec.Name

	case *forgev1.ForgejoRepository:
		return v.Spec.Owner + "/" + v.Spec.Name

	case *forgev1.ForgejoTeam:
		return v.Spec.Organization + "/" + v.Spec.Name

	case *forgev1.ForgejoMembership:
		return v.Spec.Organization + "/" + v.Spec.Username

	case *forgev1.ForgejoRobotAccount:
		return v.Spec.Username

	case *forgev1.ForgejoAccessToken:
		return v.Spec.Username + "/" + v.Spec.Name

	case *forgev1.ForgejoCollaborator:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.Username

	case *forgev1.ForgejoDeployKey:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.Title

	case *forgev1.ForgejoSSHKey:
		// The key row is the user's key with this fingerprint; fall back to the
		// raw line when it does not parse, so two identical bad lines collide.
		// Another user's CR for the same fingerprint is not a claim on this
		// row: Forgejo refuses it (KeyInUse).
		fingerprint, err := userKeyFingerprint(v.Spec.PublicKey)
		if err != nil {
			fingerprint = strings.TrimSpace(v.Spec.PublicKey)
		}

		return v.Spec.User + "/" + fingerprint

	case *forgev1.ForgejoWebhook:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.URL

	case *forgev1.ForgejoPushMirror:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" +
			v.Spec.DestinationURL

	case *forgev1.ForgejoBranchProtection:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.Branch

	case *forgev1.ForgejoTagProtection:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.Pattern

	case *forgev1.ForgejoLabel:
		return v.Spec.Owner + "/" + v.Spec.Repository + "/" + v.Spec.Name

	default:
		return ""
	}
}

func (r *Reconciler) readSecret(ctx context.Context, namespace string, ref corev1.SecretKeySelector, defaultKey string) (string, error) {
	var secret corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, &secret); err != nil {
		return "", fmt.Errorf("get referenced Secret: %w", err)
	}
	key := ref.Key
	if key == "" {
		key = defaultKey
	}
	if len(secret.Data[key]) == 0 {
		return "", fmt.Errorf("referenced Secret key %q is empty", key)
	}
	return string(secret.Data[key]), nil
}

func ManagedSetups(base Reconciler) []func(ctrl.Manager) error {
	objects := []func() client.Object{
		func() client.Object { return &forgev1.ForgejoTeam{} },
		func() client.Object { return &forgev1.ForgejoMembership{} },
		func() client.Object { return &forgev1.ForgejoRobotAccount{} },
		func() client.Object { return &forgev1.ForgejoAccessToken{} },
		func() client.Object { return &forgev1.ForgejoCollaborator{} },
		func() client.Object { return &forgev1.ForgejoDeployKey{} },
		func() client.Object { return &forgev1.ForgejoWebhook{} },
		func() client.Object { return &forgev1.ForgejoPushMirror{} },
		func() client.Object { return &forgev1.ForgejoBranchProtection{} },
		func() client.Object { return &forgev1.ForgejoTagProtection{} },
		func() client.Object { return &forgev1.ForgejoLabel{} },
	}
	out := make([]func(ctrl.Manager) error, 0, len(objects))
	for _, factory := range objects {
		reconciler := &managedReconciler{Reconciler: base, newObject: factory}
		out = append(out, reconciler.SetupWithManager)
	}
	return out
}

func (r *Reconciler) providerClient(ctx context.Context, namespace, name string) (*forgeapi.Client, error) {
	var provider forgev1.ForgejoProvider
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &provider); err != nil {
		return nil, fmt.Errorf("get provider: %w", err)
	}
	var secret corev1.Secret
	ref := provider.Spec.TokenSecretRef
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, &secret); err != nil {
		return nil, fmt.Errorf("get provider credential: %w", err)
	}
	key := ref.Key
	if key == "" {
		key = "token"
	}
	token := secret.Data[key]
	if len(token) == 0 {
		return nil, errors.New("provider credential key is empty")
	}
	timeout := provider.Spec.RequestTimeout.Duration
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return forgeapi.New(provider.Spec.URL, string(token), forgeapi.WithHTTPClient(&http.Client{Timeout: timeout, Transport: r.Transport}))
}

// providerNS resolves the namespace of a resource's ForgejoProvider: the
// explicit spec.providerNamespace if set, else the resource's own namespace.
func providerNS(objNamespace string, c forgev1.CommonSpec) string {
	if c.ProviderNamespace != "" {
		return c.ProviderNamespace
	}
	return objNamespace
}

// providerNotAuthorizedError refuses a provider in another namespace that
// has not listed the CR's namespace in spec.allowedNamespaces.
type providerNotAuthorizedError struct{ namespace, provider string }

func (e *providerNotAuthorizedError) Error() string {
	return fmt.Sprintf("provider %s does not list namespace %q in "+
		"spec.allowedNamespaces", e.provider, e.namespace)
}

func (e *providerNotAuthorizedError) ConditionReason() string {
	return "ProviderNotAuthorized"
}

// enforceProviderNamespaces gates the K5 refusal. This release ships
// spec.allowedNamespaces so providers can list their tenants first; the next
// release reverts this commit and refuses unlisted namespaces.
const enforceProviderNamespaces = false

// providerAllows reports whether provider serves object's namespace.
func providerAllows(
	provider *forgev1.ForgejoProvider,
	object client.Object,
) bool {
	namespace := object.GetNamespace()

	return !enforceProviderNamespaces || namespace == provider.Namespace ||
		slices.Contains(provider.Spec.AllowedNamespaces, namespace)
}

// commonProviderClient returns the API client of a CommonSpec object's
// provider, refusing one in another namespace that has not opted it in.
func (r *Reconciler) commonProviderClient(
	ctx context.Context,
	object client.Object,
	spec forgev1.CommonSpec,
) (*forgeapi.Client, error) {
	ref := types.NamespacedName{
		Namespace: providerNS(object.GetNamespace(), spec),
		Name:      spec.ProviderRef,
	}

	var provider forgev1.ForgejoProvider

	if err := r.Get(ctx, ref, &provider); err != nil {
		return nil, fmt.Errorf("get provider: %w", err)
	}

	if !providerAllows(&provider, object) {
		return nil, &providerNotAuthorizedError{
			namespace: object.GetNamespace(), provider: ref.String(),
		}
	}

	return r.providerClient(ctx, ref.Namespace, ref.Name)
}

// providerUnavailableError blocks a Delete-policy finalizer whose provider,
// credential or authorization the operator cannot use.
type providerUnavailableError struct{ err error }

func (e *providerUnavailableError) Error() string {
	return fmt.Sprintf("cannot delete the remote object: %v; "+
		"set deletionPolicy: Orphan to release this object without "+
		"deleting it", e.err)
}

func (e *providerUnavailableError) Unwrap() error { return e.err }

func (e *providerUnavailableError) ConditionReason() string {
	return "ProviderUnavailable"
}

// finalization is one CommonSpec object's deletion.
type finalization struct {
	object client.Object
	spec   *forgev1.CommonSpec
	status *forgev1.CommonStatus
	// isFoundWithoutID reports a remote object addressable without a
	// recorded id (push mirrors, by destination URL).
	isFoundWithoutID bool
	removeRemote     func(*forgeapi.Client) error
}

// finalize runs a deletion. Orphan, or a Delete object with nothing
// recorded, releases with no provider access.
func (r *Reconciler) finalize(
	ctx context.Context,
	f finalization,
) (ctrl.Result, error) {
	if !contains(f.object.GetFinalizers(), finalizer) {
		return ctrl.Result{}, nil
	}

	var err error

	isDelete := f.spec.DeletionPolicy == forgev1.DeletionPolicyDelete
	if isDelete && (f.status.RemoteID != "" || f.isFoundWithoutID) {
		err = r.deleteUnlessDeclared(ctx, f.object, func() error {
			return r.deleteWithProvider(ctx, f)
		})
	}

	if err == nil {
		f.object.SetFinalizers(remove(f.object.GetFinalizers(), finalizer))

		return ctrl.Result{}, r.Update(ctx, f.object)
	}

	// A failed delete keeps the finalizer: report it and retry. An unusable
	// provider is not transient, so it backs off.
	setStatus(f.status, f.object.GetGeneration(), err)

	updateErr := r.Status().Update(ctx, f.object)
	if updateErr != nil && !apierrors.IsNotFound(updateErr) {
		return ctrl.Result{}, updateErr
	}

	var unavailable *providerUnavailableError

	if errors.As(err, &unavailable) {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: time.Minute}, nil
}

// deleteUnlessDeclared runs removeRemote unless a live peer still declares
// the remote object: it will adopt it, so deleting it would destroy state
// someone else owns. Checked before any provider access.
func (r *Reconciler) deleteUnlessDeclared(
	ctx context.Context,
	object client.Object,
	removeRemote func() error,
) error {
	peers, err := r.claimPeers(ctx, object)
	if err != nil || len(peers) > 0 {
		return err
	}

	return removeRemote()
}

func (r *Reconciler) deleteWithProvider(
	ctx context.Context,
	f finalization,
) error {
	api, err := r.commonProviderClient(ctx, f.object, *f.spec)
	if err != nil {
		return &providerUnavailableError{err}
	}

	return f.removeRemote(api)
}

type ProviderReconciler struct{ Reconciler }

func (r *ProviderReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var object forgev1.ForgejoProvider
	if err := r.Get(ctx, req.NamespacedName, &object); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	api, err := r.providerClient(ctx, object.Namespace, object.Name)
	if err == nil {
		err = api.Do(ctx, http.MethodGet, "version", nil, nil)
	}
	setStatus(&object.Status, object.Generation, err)
	if updateErr := r.Status().Update(ctx, &object); updateErr != nil {
		return ctrl.Result{}, updateErr
	}
	if err != nil {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	return ctrl.Result{RequeueAfter: 10 * time.Minute}, nil
}
func (r *ProviderReconciler) SetupWithManager(m ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(m).For(&forgev1.ForgejoProvider{}).WithEventFilter(primaryResourceChanges()).Complete(r)
}

type OrganizationReconciler struct{ Reconciler }

func (r *OrganizationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var object forgev1.ForgejoOrganization
	if err := r.Get(ctx, req.NamespacedName, &object); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !object.DeletionTimestamp.IsZero() {
		removeRemote := func(api *forgeapi.Client) error {
			path := "orgs/" + esc(object.Spec.Name)

			err := api.Do(ctx, http.MethodDelete, path, nil, nil)
			if isNotFound(err) {
				return nil
			}

			return err
		}

		return r.finalize(ctx, finalization{
			object: &object, spec: &object.Spec.CommonSpec,
			status: &object.Status, removeRemote: removeRemote,
		})
	}

	api, err := r.commonProviderClient(ctx, &object, object.Spec.CommonSpec)
	if err == nil {
		err = r.ensureUniqueOwner(ctx, &object)
	}
	if err == nil && object.Spec.DeletionPolicy == forgev1.DeletionPolicyDelete && !contains(object.Finalizers, finalizer) {
		object.Finalizers = append(object.Finalizers, finalizer)
		if err := r.Update(ctx, &object); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err == nil {
		var remote struct {
			ID int64 `json:"id"`
		}
		err = api.Do(ctx, http.MethodGet, "orgs/"+object.Spec.Name, nil, &remote)
		payload := map[string]any{}
		if object.Spec.FullName != "" {
			payload["full_name"] = object.Spec.FullName
		}
		if object.Spec.Description != "" {
			payload["description"] = object.Spec.Description
		}
		if object.Spec.Visibility != "" {
			payload["visibility"] = object.Spec.Visibility
		}
		var apiErr *forgeapi.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			payload["username"] = object.Spec.Name
			err = api.Do(ctx, http.MethodPost, "orgs", payload, &remote)
		} else if err == nil && len(payload) > 0 {
			err = api.Do(ctx, http.MethodPatch, "orgs/"+object.Spec.Name, payload, nil)
		}
		// Record the id as soon as the org exists: deletion is gated on it.
		if remote.ID != 0 {
			object.Status.RemoteID = fmt.Sprint(remote.ID)
		}
	}
	setStatus(&object.Status, object.Generation, err)
	if updateErr := r.Status().Update(ctx, &object); updateErr != nil {
		return ctrl.Result{}, updateErr
	}
	if err != nil {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	return ctrl.Result{RequeueAfter: 10 * time.Minute}, nil
}
func (r *OrganizationReconciler) SetupWithManager(m ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(m).For(&forgev1.ForgejoOrganization{}).WithEventFilter(primaryResourceChanges()).Complete(r)
}

type RepositoryReconciler struct{ Reconciler }

func (r *RepositoryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var object forgev1.ForgejoRepository
	if err := r.Get(ctx, req.NamespacedName, &object); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !object.DeletionTimestamp.IsZero() {
		removeRemote := func(api *forgeapi.Client) error {
			path := repoPath(object.Spec.Owner, object.Spec.Name)

			err := api.Do(ctx, http.MethodDelete, path, nil, nil)
			if isNotFound(err) {
				return nil
			}

			return err
		}

		return r.finalize(ctx, finalization{
			object: &object, spec: &object.Spec.CommonSpec,
			status: &object.Status, removeRemote: removeRemote,
		})
	}

	api, err := r.commonProviderClient(ctx, &object, object.Spec.CommonSpec)
	if err == nil {
		err = r.ensureUniqueOwner(ctx, &object)
	}
	if err == nil && object.Spec.DeletionPolicy == forgev1.DeletionPolicyDelete && !contains(object.Finalizers, finalizer) {
		object.Finalizers = append(object.Finalizers, finalizer)
		if err := r.Update(ctx, &object); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err == nil {
		path := "repos/" + object.Spec.Owner + "/" + object.Spec.Name
		var remote struct {
			ID int64 `json:"id"`
		}
		err = api.Do(ctx, http.MethodGet, path, nil, &remote)
		var apiErr *forgeapi.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			if object.Spec.Import != nil {
				payload := map[string]any{"clone_addr": object.Spec.Import.CloneURL, "repo_owner": object.Spec.Owner, "repo_name": object.Spec.Name}
				if object.Spec.Description != "" {
					payload["description"] = object.Spec.Description
				}
				if object.Spec.Import.CredentialsSecretRef != nil {
					credential, secretErr := r.readSecret(ctx, object.Namespace, *object.Spec.Import.CredentialsSecretRef, "token")
					if secretErr != nil {
						err = secretErr
					} else {
						payload["auth_token"] = credential
					}
				}
				if err == nil {
					err = api.Do(ctx, http.MethodPost, "repos/migrate", payload, &remote)
				}
			} else {
				payload := map[string]any{"name": object.Spec.Name}
				if object.Spec.Description != "" {
					payload["description"] = object.Spec.Description
				}
				// Owner may be an organization or a user. Orgs create via
				// /orgs/{owner}/repos; a user needs the admin create-for-user
				// endpoint. The operator token is a site admin, so try the org
				// path and fall back to the admin path when the owner isn't an
				// org (404) — supporting user-owned repos, not just orgs.
				err = api.Do(ctx, http.MethodPost, "orgs/"+object.Spec.Owner+"/repos", payload, &remote)
				var apiErr *forgeapi.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					err = api.Do(ctx, http.MethodPost, "admin/users/"+object.Spec.Owner+"/repos", payload, &remote)
				}
			}
		}
		// Record the id as soon as the repository exists: deletion is gated on
		// it, so a failed settings call below must not hide the repository.
		if remote.ID != 0 {
			object.Status.RemoteID = fmt.Sprint(remote.ID)
		}

		// Creation and adoption both need the declared settings. The create API
		// does not expose every edit option, including manual merge detection.
		if err == nil {
			payload := repositoryPatch(object.Spec)
			if len(payload) > 0 {
				err = api.Do(ctx, http.MethodPatch, path, payload, nil)
			}
		}
		if err == nil && len(object.Spec.Topics) > 0 {
			err = api.Do(ctx, http.MethodPut, path+"/topics", map[string]any{"topics": object.Spec.Topics}, nil)
		}
	}
	setStatus(&object.Status, object.Generation, err)
	if updateErr := r.Status().Update(ctx, &object); updateErr != nil {
		return ctrl.Result{}, updateErr
	}
	if err != nil {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	return ctrl.Result{RequeueAfter: 10 * time.Minute}, nil
}

func repositoryPatch(spec forgev1.RepositorySpec) map[string]any {
	payload := map[string]any{}
	if spec.Description != "" {
		payload["description"] = spec.Description
	}
	if spec.DefaultBranch != "" {
		payload["default_branch"] = spec.DefaultBranch
	}
	if spec.Visibility != "" {
		payload["private"] = spec.Visibility == "private"
	}
	for feature, enabled := range spec.Features {
		payload["has_"+feature] = enabled
	}
	if spec.Website != nil {
		payload["website"] = *spec.Website
	}
	if spec.ExternalWikiURL != nil {
		payload["has_wiki"] = true
		if *spec.ExternalWikiURL != "" {
			payload["external_wiki"] = map[string]string{"external_wiki_url": *spec.ExternalWikiURL}
		}
	}
	if tracker := spec.ExternalTracker; tracker != nil {
		payload["has_issues"] = true
		if tracker.URL != "" {
			style := tracker.Style
			if style == "" {
				style = "numeric"
			}
			payload["external_tracker"] = map[string]string{
				"external_tracker_url":            tracker.URL,
				"external_tracker_format":         tracker.URLFormat,
				"external_tracker_style":          style,
				"external_tracker_regexp_pattern": tracker.RegexpPattern,
			}
		}
	}
	if spec.AllowManualMerge != nil {
		payload["allow_manual_merge"] = *spec.AllowManualMerge
	}
	if spec.AutodetectManualMerge != nil {
		payload["autodetect_manual_merge"] = *spec.AutodetectManualMerge
	}
	return payload
}
func (r *RepositoryReconciler) SetupWithManager(m ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(m).For(&forgev1.ForgejoRepository{}).WithEventFilter(primaryResourceChanges()).Complete(r)
}

func setStatus(status *forgev1.CommonStatus, generation int64, reconcileErr error) {
	now := metav1.Now()
	status.ObservedGeneration = generation
	status.LastReconciliationTime = &now
	ready, synced, degraded := metav1.ConditionTrue, metav1.ConditionTrue, metav1.ConditionFalse
	reason, message := "Reconciled", "remote resource matches the declared state"
	if reconcileErr != nil {
		ready, synced, degraded = metav1.ConditionFalse, metav1.ConditionFalse, metav1.ConditionTrue
		reason, message = "ReconcileFailed", reconcileErr.Error()
		// A failure that names its own condition reason is one an operator has
		// to act on specifically, not another generic reconcile error.
		var reasoned interface{ ConditionReason() string }
		if errors.As(reconcileErr, &reasoned) {
			reason = reasoned.ConditionReason()
		}
	}
	apimeta.SetStatusCondition(&status.Conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: reason, Message: message, ObservedGeneration: generation})
	apimeta.SetStatusCondition(&status.Conditions, metav1.Condition{Type: "Synced", Status: synced, Reason: reason, Message: message, ObservedGeneration: generation})
	apimeta.SetStatusCondition(&status.Conditions, metav1.Condition{Type: "Degraded", Status: degraded, Reason: reason, Message: message, ObservedGeneration: generation})
}

var _ = finalizer
