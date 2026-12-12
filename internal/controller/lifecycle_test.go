package controller

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// lifecycleProvider returns a provider and its token Secret in namespace.
func lifecycleProvider(namespace, url string) []client.Object {
	const name = "code"

	return []client.Object{
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name + "-token",
				Namespace: namespace,
			},
			Data: map[string][]byte{"token": []byte("admin-token")},
		},
		&forgev1.ForgejoProvider{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: forgev1.ForgejoProviderSpec{
				URL: url,
				TokenSecretRef: corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: name + "-token",
					},
					Key: "token",
				},
			},
		},
	}
}

func lifecycleKube(objects ...client.Object) client.Client {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = forgev1.AddToScheme(scheme)

	return fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&forgev1.ForgejoWebhook{}, &forgev1.ForgejoOrganization{}, &forgev1.ForgejoRepository{}, &forgev1.ForgejoTeam{}, &forgev1.ForgejoCollaborator{}, &forgev1.ForgejoSSHKey{}).
		WithObjects(objects...).Build()
}

// recordingForgejo answers every request with status(method, path) and records
// "METHOD path" (path without /api/v1/).
func recordingForgejo(
	status func(method, path string) (int, string),
) (http.RoundTripper, *[]string) {
	var requests []string

	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		path := r.URL.Path[len("/api/v1/"):]
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}

		requests = append(requests, r.Method+" "+path)
		code, body := status(r.Method, path)

		return response(code, body), nil
	}), &requests
}

func deletingCommon(
	policy forgev1.DeletionPolicy,
) (metav1.ObjectMeta, forgev1.CommonSpec) {
	now := metav1.Now()

	return metav1.ObjectMeta{
			Name:              "x",
			Namespace:         "forgejo",
			Finalizers:        []string{finalizer},
			DeletionTimestamp: &now,
			Generation:        1,
		},
		forgev1.CommonSpec{
			ProviderRef:    "code",
			DeletionPolicy: policy,
		}
}

func conditionOf(conditions []metav1.Condition) *metav1.Condition {
	return apimeta.FindStatusCondition(conditions, "Ready")
}

// requireReportedRetry asserts a failed deletion kept its finalizer, reported
// Ready=False and will be retried.
func requireReportedRetry(
	t *testing.T,
	finalizers []string,
	conditions []metav1.Condition,
	isRetried bool,
) {
	t.Helper()

	ready := conditionOf(conditions)
	reported := ready != nil && ready.Status == metav1.ConditionFalse
	ok := contains(finalizers, finalizer) && reported && isRetried

	if !ok {
		t.Fatalf(
			"finalizers=%v ready=%+v retried=%t",
			finalizers,
			ready,
			isRetried,
		)
	}
}

func requireRequested(t *testing.T, requests []string, prefix string) {
	t.Helper()

	for _, request := range requests {
		if strings.HasPrefix(request, prefix) {
			return
		}
	}

	t.Fatalf("no %s request in %v", prefix, requests)
}

var lifecycleRequest = ctrl.Request{
	NamespacedName: types.NamespacedName{Namespace: "forgejo", Name: "x"},
}

// K2: a failed remote DELETE of an org or repo must be reported and retried,
// not swallowed with a nil result and no status.
func TestOrgRepoFailedDeleteIsReportedAndRetried_K2(t *testing.T) {
	fail := func(method, _ string) (int, string) {
		if method == http.MethodDelete {
			return http.StatusInternalServerError, `{"message":"boom"}`
		}

		return http.StatusOK, `{"id":7}`
	}

	t.Run("organization", func(t *testing.T) {
		meta, common := deletingCommon(forgev1.DeletionPolicyDelete)
		object := &forgev1.ForgejoOrganization{
			ObjectMeta: meta,
			Spec: forgev1.OrganizationSpec{
				CommonSpec: common,
				Name:       "acme",
			},
			Status: forgev1.CommonStatus{RemoteID: "7"},
		}
		kube := lifecycleKube(
			append(
				lifecycleProvider("forgejo", "http://forgejo.invalid"),
				object,
			)...)
		transport, requests := recordingForgejo(fail)
		r := &OrganizationReconciler{
			Reconciler{Client: kube, Transport: transport},
		}
		result, err := r.Reconcile(context.Background(), lifecycleRequest)

		var stored forgev1.ForgejoOrganization

		if getErr := kube.Get(
			context.Background(),
			lifecycleRequest.NamespacedName,
			&stored,
		); getErr != nil {
			t.Fatal(getErr)
		}

		requireReportedRetry(
			t,
			stored.Finalizers,
			stored.Status.Conditions,
			err != nil || result.RequeueAfter > 0,
		)
		requireRequested(t, *requests, http.MethodDelete)
	})
	t.Run("repository", func(t *testing.T) {
		meta, common := deletingCommon(forgev1.DeletionPolicyDelete)
		object := &forgev1.ForgejoRepository{
			ObjectMeta: meta,
			Spec: forgev1.RepositorySpec{
				CommonSpec: common,
				Owner:      "acme",
				Name:       "app",
			},
			Status: forgev1.CommonStatus{RemoteID: "7"},
		}
		kube := lifecycleKube(
			append(
				lifecycleProvider("forgejo", "http://forgejo.invalid"),
				object,
			)...)
		transport, requests := recordingForgejo(fail)
		r := &RepositoryReconciler{
			Reconciler{Client: kube, Transport: transport},
		}
		result, err := r.Reconcile(context.Background(), lifecycleRequest)

		var stored forgev1.ForgejoRepository

		if getErr := kube.Get(
			context.Background(),
			lifecycleRequest.NamespacedName,
			&stored,
		); getErr != nil {
			t.Fatal(getErr)
		}

		requireReportedRetry(
			t,
			stored.Finalizers,
			stored.Status.Conditions,
			err != nil || result.RequeueAfter > 0,
		)
		requireRequested(t, *requests, http.MethodDelete)
	})
}

// lifecycleKind builds one kind's deleting object and its reconciler, so the
// shared deletion rules are tested across Org, Repo, managed kinds and SSH.
type lifecycleKind struct {
	name       string
	object     func(policy forgev1.DeletionPolicy, remoteID string) client.Object
	reconciler func(kube client.Client, transport http.RoundTripper) reconcile.Reconciler
	conditions func(object client.Object) []metav1.Condition
}

func lifecycleKinds() []lifecycleKind {
	return []lifecycleKind{
		{
			name: "organization",
			object: func(policy forgev1.DeletionPolicy, remoteID string) client.Object {
				meta, common := deletingCommon(policy)

				return &forgev1.ForgejoOrganization{
					ObjectMeta: meta,
					Spec: forgev1.OrganizationSpec{
						CommonSpec: common,
						Name:       "acme",
					},
					Status: forgev1.CommonStatus{RemoteID: remoteID},
				}
			},
			reconciler: func(kube client.Client, transport http.RoundTripper) reconcile.Reconciler {
				return &OrganizationReconciler{
					Reconciler{Client: kube, Transport: transport},
				}
			},
			conditions: func(object client.Object) []metav1.Condition {
				return object.(*forgev1.ForgejoOrganization).Status.Conditions
			},
		},
		{
			name: "repository",
			object: func(policy forgev1.DeletionPolicy, remoteID string) client.Object {
				meta, common := deletingCommon(policy)

				return &forgev1.ForgejoRepository{
					ObjectMeta: meta,
					Spec: forgev1.RepositorySpec{
						CommonSpec: common,
						Owner:      "acme",
						Name:       "app",
					},
					Status: forgev1.CommonStatus{RemoteID: remoteID},
				}
			},
			reconciler: func(kube client.Client, transport http.RoundTripper) reconcile.Reconciler {
				return &RepositoryReconciler{
					Reconciler{Client: kube, Transport: transport},
				}
			},
			conditions: func(object client.Object) []metav1.Condition {
				return object.(*forgev1.ForgejoRepository).Status.Conditions
			},
		},
		{
			name: "team",
			object: func(policy forgev1.DeletionPolicy, remoteID string) client.Object {
				meta, common := deletingCommon(policy)

				return &forgev1.ForgejoTeam{
					ObjectMeta: meta,
					Spec: forgev1.TeamSpec{
						CommonSpec:   common,
						Organization: "acme",
						Name:         "devs",
					},
					Status: forgev1.CommonStatus{RemoteID: remoteID},
				}
			},
			reconciler: func(kube client.Client, transport http.RoundTripper) reconcile.Reconciler {
				return &managedReconciler{
					Reconciler: Reconciler{Client: kube, Transport: transport},
					newObject:  func() client.Object { return &forgev1.ForgejoTeam{} },
				}
			},
			conditions: func(object client.Object) []metav1.Condition {
				return object.(*forgev1.ForgejoTeam).Status.Conditions
			},
		},
		{
			name: "sshkey",
			object: func(policy forgev1.DeletionPolicy, remoteID string) client.Object {
				meta, common := deletingCommon(policy)

				return &forgev1.ForgejoSSHKey{
					ObjectMeta: meta,
					Spec: forgev1.SSHKeySpec{
						ProviderRef:    common.ProviderRef,
						User:           "jake",
						Title:          "signing",
						PublicKey:      signingKey,
						DeletionPolicy: policy,
					},
					Status: forgev1.SSHKeyStatus{
						CommonStatus: forgev1.CommonStatus{RemoteID: remoteID},
					},
				}
			},
			reconciler: func(kube client.Client, transport http.RoundTripper) reconcile.Reconciler {
				return &SSHKeyReconciler{
					Reconciler: Reconciler{Client: kube, Transport: transport},
				}
			},
			conditions: func(object client.Object) []metav1.Condition {
				return object.(*forgev1.ForgejoSSHKey).Status.Conditions
			},
		},
	}
}

// storedObject re-reads object; nil means the API server finished deleting it.
func storedObject(
	t *testing.T,
	kube client.Client,
	object client.Object,
) client.Object {
	t.Helper()

	stored, ok := object.DeepCopyObject().(client.Object)
	if !ok {
		t.Fatal("not a client.Object")
	}

	err := kube.Get(
		context.Background(),
		client.ObjectKeyFromObject(object),
		stored,
	)
	if apierrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		t.Fatal(err)
	}

	return stored
}

// K1: with the provider gone (a namespace teardown deletes it first), Orphan
// and objects with nothing recorded must release; Delete must report
// ProviderUnavailable, keep the finalizer, and back off.
func TestDeletionWithoutProvider_K1(t *testing.T) {
	transport, requests := recordingForgejo(
		func(string, string) (int, string) { return http.StatusOK, "{}" },
	)

	for _, kind := range lifecycleKinds() {
		t.Run(kind.name+"/orphan releases", func(t *testing.T) {
			kube := lifecycleKube(
				kind.object(forgev1.DeletionPolicyOrphan, "7"),
			)
			if _, err := kind.reconciler(kube, transport).
				Reconcile(context.Background(), lifecycleRequest); err != nil {
				t.Fatal(err)
			}

			if stored := storedObject(
				t,
				kube,
				kind.object("", ""),
			); stored != nil {
				t.Fatalf("finalizer kept: %v", stored.GetFinalizers())
			}
		})
		t.Run(kind.name+"/nothing recorded releases", func(t *testing.T) {
			kube := lifecycleKube(kind.object(forgev1.DeletionPolicyDelete, ""))
			if _, err := kind.reconciler(kube, transport).
				Reconcile(context.Background(), lifecycleRequest); err != nil {
				t.Fatal(err)
			}

			if stored := storedObject(
				t,
				kube,
				kind.object("", ""),
			); stored != nil {
				t.Fatalf("finalizer kept: %v", stored.GetFinalizers())
			}
		})
		t.Run(
			kind.name+"/delete blocks until flipped to orphan",
			func(t *testing.T) {
				kube := lifecycleKube(
					kind.object(forgev1.DeletionPolicyDelete, "7"),
				)
				reconciler := kind.reconciler(kube, transport)

				_, err := reconciler.Reconcile(
					context.Background(),
					lifecycleRequest,
				)

				stored := storedObject(t, kube, kind.object("", ""))
				if err == nil || stored == nil {
					t.Fatalf(
						"err=%v stored=%v: Delete without a provider must back off and keep the object",
						err,
						stored,
					)
				}

				ready := conditionOf(kind.conditions(stored))

				hasHint := ready != nil &&
					strings.Contains(ready.Message, "deletionPolicy: Orphan")
				isUnavailable := ready != nil &&
					ready.Reason == "ProviderUnavailable"
				isKept := contains(stored.GetFinalizers(), finalizer)
				isBlocked := isUnavailable && hasHint && isKept

				if !isBlocked {
					t.Fatalf(
						"ready=%+v finalizers=%v",
						ready,
						stored.GetFinalizers(),
					)
				}

				// The documented escape hatch: flip to Orphan, no provider needed.
				flipped := kind.object(forgev1.DeletionPolicyOrphan, "7")
				flipped.SetResourceVersion(stored.GetResourceVersion())
				flipped.SetDeletionTimestamp(stored.GetDeletionTimestamp())

				if err := kube.Update(
					context.Background(),
					flipped,
				); err != nil {
					t.Fatal(err)
				}

				if _, err := reconciler.Reconcile(
					context.Background(),
					lifecycleRequest,
				); err != nil {
					t.Fatal(err)
				}

				if stored := storedObject(t, kube, flipped); stored != nil {
					t.Fatalf(
						"Orphan did not release: %v",
						stored.GetFinalizers(),
					)
				}
			},
		)
	}

	if len(*requests) != 0 {
		t.Fatalf("Forgejo called without a provider: %v", *requests)
	}
}

// K1: deletion is now gated on status.remoteID, so a repository that exists
// remotely must record it even when a later settings call fails.
func TestRepositoryRecordsRemoteIDBeforeSettings_K1(t *testing.T) {
	object := &forgev1.ForgejoRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "forgejo"},
		Spec: forgev1.RepositorySpec{
			CommonSpec:  forgev1.CommonSpec{ProviderRef: "code"},
			Owner:       "acme",
			Name:        "app",
			Description: "declared",
		},
	}
	kube := lifecycleKube(
		append(
			lifecycleProvider("forgejo", "http://forgejo.invalid"),
			object,
		)...)
	transport, _ := recordingForgejo(func(method, _ string) (int, string) {
		switch method {
		case http.MethodGet:
			return http.StatusNotFound, "{}"

		case http.MethodPost:
			return http.StatusCreated, `{"id":9}`

		default:
			return http.StatusInternalServerError, `{"message":"boom"}`
		}
	})
	r := &RepositoryReconciler{Reconciler{Client: kube, Transport: transport}}

	if _, err := r.Reconcile(
		context.Background(),
		lifecycleRequest,
	); err != nil {
		t.Fatal(err)
	}

	var stored forgev1.ForgejoRepository

	if err := kube.Get(
		context.Background(),
		lifecycleRequest.NamespacedName,
		&stored,
	); err != nil {
		t.Fatal(err)
	}

	if stored.Status.RemoteID != "9" {
		t.Fatalf(
			"remoteID=%q, want 9 recorded once the repository exists",
			stored.Status.RemoteID,
		)
	}
}

func requestFor(object client.Object) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKeyFromObject(object)}
}

func readyOf(
	t *testing.T,
	kube client.Client,
	object client.Object,
) *metav1.Condition {
	t.Helper()

	stored := storedObject(t, kube, object)
	if stored == nil {
		t.Fatalf("%s is gone", object.GetName())
	}

	_, status := managedFields(stored)

	if status == nil {
		switch v := stored.(type) {
		case *forgev1.ForgejoOrganization:
			status = &v.Status

		case *forgev1.ForgejoRepository:
			status = &v.Status

		case *forgev1.ForgejoSSHKey:
			status = &v.Status.CommonStatus
		}
	}

	return conditionOf(status.Conditions)
}

// K3: a GitOps rename creates B before pruning A. The older claim wins, the
// newer one waits, and A's deletion must neither block on B nor delete the
// remote org B is about to adopt.
func TestDuplicateOwnerRenameFlow_K3(t *testing.T) {
	older := metav1.NewTime(metav1.Now().Add(-time.Hour))
	a := &forgev1.ForgejoOrganization{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "a",
			Namespace:         "argo",
			CreationTimestamp: older,
			Finalizers:        []string{finalizer},
		},
		Spec: forgev1.OrganizationSpec{
			CommonSpec: forgev1.CommonSpec{
				ProviderRef:    "code",
				DeletionPolicy: forgev1.DeletionPolicyDelete,
			},
			Name: "acme",
		},
		Status: forgev1.CommonStatus{RemoteID: "7"},
	}
	b := a.DeepCopy()
	b.Name = "b"
	b.CreationTimestamp = metav1.Now()
	b.Finalizers = nil
	b.Status = forgev1.CommonStatus{}

	kube := lifecycleKube(
		append(
			lifecycleProvider("argo", "http://argo-forgejo.invalid"),
			a,
			b,
		)...)
	transport, requests := recordingForgejo(
		func(string, string) (int, string) { return http.StatusOK, `{"id":7}` },
	)
	r := &OrganizationReconciler{Reconciler{Client: kube, Transport: transport}}
	ctx := context.Background()

	for _, object := range []client.Object{a, b} {
		if _, err := r.Reconcile(ctx, requestFor(object)); err != nil {
			t.Fatal(err)
		}
	}

	if ready := readyOf(t, kube, a); ready.Status != metav1.ConditionTrue {
		t.Fatalf("older claim a must win: %+v", ready)
	}

	waiting := readyOf(t, kube, b)
	isWaiting := waiting.Status == metav1.ConditionFalse &&
		strings.Contains(waiting.Message, "already claimed by")

	if !isWaiting {
		t.Fatalf("newer claim b must wait: %+v", waiting)
	}

	if err := kube.Delete(ctx, storedObject(t, kube, a)); err != nil {
		t.Fatal(err)
	}

	*requests = nil

	if _, err := r.Reconcile(ctx, requestFor(a)); err != nil {
		t.Fatal(err)
	}

	if stored := storedObject(t, kube, a); stored != nil {
		t.Fatalf("a not released: %v", stored.GetFinalizers())
	}

	for _, request := range *requests {
		if strings.HasPrefix(request, http.MethodDelete) {
			t.Fatalf("a deleted the org b still declares: %v", *requests)
		}
	}

	if _, err := r.Reconcile(ctx, requestFor(b)); err != nil {
		t.Fatal(err)
	}

	var stored forgev1.ForgejoOrganization

	if err := kube.Get(
		ctx,
		client.ObjectKeyFromObject(b),
		&stored,
	); err != nil {
		t.Fatal(err)
	}

	ready := conditionOf(stored.Status.Conditions)
	isOwner := ready.Status == metav1.ConditionTrue &&
		stored.Status.RemoteID == "7"

	if !isOwner {
		t.Fatalf(
			"b did not take over: ready=%+v remoteID=%q",
			ready,
			stored.Status.RemoteID,
		)
	}
}

// K3: a Delete-policy object must not delete a remote object that a live
// peer still declares, whichever of them recorded the id.
func TestDeleteWithLivePeerSkipsRemoteDelete_K3(t *testing.T) {
	for _, kind := range lifecycleKinds() {
		t.Run(kind.name, func(t *testing.T) {
			peer := kind.object(forgev1.DeletionPolicyDelete, "")
			peer.SetName("y")
			peer.SetDeletionTimestamp(nil)
			peer.SetFinalizers(nil)

			objects := append(
				allowSSH(
					lifecycleProvider("forgejo", "http://forgejo.invalid"),
				),
				kind.object(forgev1.DeletionPolicyDelete, "7"),
				peer,
			)
			kube := lifecycleKube(objects...)
			transport, requests := recordingForgejo(
				func(string, string) (int, string) { return http.StatusOK, "{}" },
			)

			if _, err := kind.reconciler(kube, transport).
				Reconcile(context.Background(), lifecycleRequest); err != nil {
				t.Fatal(err)
			}

			if stored := storedObject(
				t,
				kube,
				kind.object("", ""),
			); stored != nil {
				t.Fatalf("finalizer kept: %v", stored.GetFinalizers())
			}

			if len(*requests) != 0 {
				t.Fatalf(
					"remote touched while a live peer declares it: %v",
					*requests,
				)
			}
		})
	}
}

func claimRepo(
	namespace, name, providerNamespace string,
	created time.Time,
) *forgev1.ForgejoRepository {
	return &forgev1.ForgejoRepository{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         namespace,
			CreationTimestamp: metav1.NewTime(created),
		},
		Spec: forgev1.RepositorySpec{
			CommonSpec: forgev1.CommonSpec{
				ProviderRef:       "code",
				ProviderNamespace: providerNamespace,
			},
			Owner: "jake",
			Name:  "x",
		},
	}
}

// reconcileReady reconciles each repository and reports which became Ready.
func reconcileReady(
	t *testing.T,
	kube client.Client,
	repos ...client.Object,
) map[string]bool {
	t.Helper()

	transport, _ := recordingForgejo(
		func(string, string) (int, string) { return http.StatusOK, `{"id":5}` },
	)
	r := &RepositoryReconciler{Reconciler{Client: kube, Transport: transport}}
	ready := map[string]bool{}

	for _, repo := range repos {
		if _, err := r.Reconcile(
			context.Background(),
			requestFor(repo),
		); err != nil {
			t.Fatal(err)
		}

		condition := readyOf(t, kube, repo)
		ready[repo.GetNamespace()+"/"+repo.GetName()] = condition.Status == metav1.ConditionTrue
	}

	return ready
}

// K4: argo/repo-x and forgejo/repo-x on two providers sharing one URL target
// the same remote repository: exactly one may own it.
func TestClaimSpansNamespacesOnProviderURL_K4(t *testing.T) {
	now := time.Now()

	objects := append(
		lifecycleProvider("argo", "http://Forgejo-HTTP.forgejo.svc:3000/"),
		lifecycleProvider("forgejo", "http://forgejo-http.forgejo.svc:3000")...)
	argo := claimRepo("argo", "repo-x", "", now)
	forgejo := claimRepo("forgejo", "repo-x", "", now.Add(-time.Hour))
	kube := lifecycleKube(append(objects, argo, forgejo)...)

	ready := reconcileReady(t, kube, argo, forgejo)
	if !ready["forgejo/repo-x"] || ready["argo/repo-x"] {
		t.Fatalf("ready=%v, want only the older forgejo/repo-x", ready)
	}
}

// K3: a claimant that never reconciled (no status.remoteID) cannot displace
// one that has, however old: a tenant's provider with a junk token pointed at
// the real URL must not squat a name a legit team declares later.
func TestClaimPrefersRecordedRemoteID_K3(t *testing.T) {
	now := time.Now()

	objects := append(
		lifecycleProvider("evil", "http://forgejo.invalid"),
		lifecycleProvider("forgejo", "http://forgejo.invalid")...)
	squatter := claimRepo("evil", "repo-x", "", now.Add(-time.Hour))
	legit := claimRepo("forgejo", "repo-x", "", now)
	legit.Status.RemoteID = "5"
	kube := lifecycleKube(append(objects, squatter, legit)...)

	ready := reconcileReady(t, kube, squatter, legit)
	if !ready["forgejo/repo-x"] || ready["evil/repo-x"] {
		t.Fatalf("ready=%v, want only forgejo/repo-x", ready)
	}
}

// K4: the same remote name on two different Forgejo instances is no conflict,
// even with the same providerRef name.
func TestClaimDistinguishesProviderURLs_K4(t *testing.T) {
	now := time.Now()

	objects := append(
		lifecycleProvider("argo", "http://one.invalid"),
		allowNamespaces(
			lifecycleProvider("forgejo", "http://two.invalid"),
			"argo",
		)...)
	local := claimRepo("argo", "repo-local", "", now)
	shared := claimRepo("argo", "repo-shared", "forgejo", now.Add(time.Minute))
	kube := lifecycleKube(append(objects, local, shared)...)

	ready := reconcileReady(t, kube, local, shared)
	if !ready["argo/repo-local"] || !ready["argo/repo-shared"] {
		t.Fatalf("ready=%v, want both", ready)
	}
}

// K8: a team created on a pass whose repo PUT then fails must still record
// its id, or a Delete-policy deletion orphans the team and its grants.
func TestTeamRecordsIDWhenRepoGrantFails_K8(t *testing.T) {
	team := &forgev1.ForgejoTeam{
		ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "forgejo"},
		Spec: forgev1.TeamSpec{
			CommonSpec: forgev1.CommonSpec{
				ProviderRef:    "code",
				DeletionPolicy: forgev1.DeletionPolicyDelete,
			},
			Organization: "acme",
			Name:         "devs",
			Repositories: []string{"app"},
		},
	}
	kube := lifecycleKube(
		append(lifecycleProvider("forgejo", "http://forgejo.invalid"), team)...)
	transport, requests := recordingForgejo(
		func(method, _ string) (int, string) {
			switch method {
			case http.MethodGet:
				return http.StatusOK, `{"data":[]}`

			case http.MethodPost:
				return http.StatusCreated, `{"id":42}`

			case http.MethodPut:
				return http.StatusNotFound, `{"message":"repo not created yet"}`

			default:
				return http.StatusNoContent, ""
			}
		},
	)
	r := &managedReconciler{
		Reconciler: Reconciler{Client: kube, Transport: transport},
		newObject:  func() client.Object { return &forgev1.ForgejoTeam{} },
	}
	ctx := context.Background()

	if _, err := r.Reconcile(ctx, lifecycleRequest); err != nil {
		t.Fatal(err)
	}

	if err := kube.Delete(ctx, storedObject(t, kube, team)); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(ctx, lifecycleRequest); err != nil {
		t.Fatal(err)
	}

	requireRequested(t, *requests, "DELETE teams/42")
}

// registeredSSHKey is a fixture mutation: the key is registered as id 41.
func registeredSSHKey(key *forgev1.ForgejoSSHKey) {
	key.Status.RemoteID = "41"
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// K21: withdrawing SSH authorization must revoke the registered key, after
// two unauthorized observations at least 60s apart, like GPG.
func TestSSHKeyRevokedAfterAuthorizationWithdrawn_K21(t *testing.T) {
	r, kube, req, forgejo := sshKeyFixture(t, nil, registeredSSHKey)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}
	clock := &testClock{now: time.Date(2026, 12, 6, 12, 0, 0, 500, time.UTC)}
	r.Now = clock.Now
	ctx := context.Background()

	for _, step := range []time.Duration{0, 59 * time.Second} {
		clock.now = clock.now.Add(step)

		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}

		if forgejo.count("DELETE") != 0 {
			t.Fatalf("revoked before the 60s debounce: %v", forgejo.requests)
		}
	}

	if storedSSHKey(t, kube, req).Status.UnauthorizedSince == nil {
		t.Fatal("first unauthorized observation not recorded")
	}

	clock.now = clock.now.Add(2 * time.Second)

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}

	stored := storedSSHKey(t, kube, req)
	if forgejo.count("DELETE user/keys/41") != 1 ||
		stored.Status.RemoteID != "" {
		t.Fatalf(
			"key not revoked: remoteID=%q requests=%v",
			stored.Status.RemoteID,
			forgejo.requests,
		)
	}
}

// K21: an authorized observation clears the debounce.
func TestSSHKeyAuthorizedObservationClearsDebounce_K21(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	policy := &forgev1.SSHKeyPolicy{AllowedUsers: []string{"jake"}}
	r, kube, req, forgejo := sshKeyFixture(
		t,
		policy,
		func(key *forgev1.ForgejoSSHKey) {
			registeredSSHKey(key)

			key.Status.UnauthorizedSince = &since
		},
	)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	stored := storedSSHKey(t, kube, req)
	if stored.Status.UnauthorizedSince != nil || forgejo.count("DELETE") != 0 {
		t.Fatalf(
			"unauthorizedSince=%v requests=%v",
			stored.Status.UnauthorizedSince,
			forgejo.requests,
		)
	}
}

// K21: promoting the target to site administrator revokes immediately.
func TestSSHKeyAdminPromotionRevokesImmediately_K21(t *testing.T) {
	policy := &forgev1.SSHKeyPolicy{AllowedUsers: []string{"jake"}}
	r, kube, req, forgejo := sshKeyFixture(t, policy, registeredSSHKey)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}
	forgejo.admin = true

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	stored := storedSSHKey(t, kube, req)
	if forgejo.count("DELETE user/keys/41") != 1 ||
		stored.Status.RemoteID != "" {
		t.Fatalf(
			"admin target not revoked: remoteID=%q requests=%v",
			stored.Status.RemoteID,
			forgejo.requests,
		)
	}
}

// K21: revocation must not delete a key a live peer CR still declares.
func TestSSHKeyRevocationSparesDeclaredKey_K21(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	// Self (argo) is outside sshKeys.allowedNamespaces; the peer, in the
	// provider's own namespace, is authorized.
	r, kube, req, forgejo := sshKeyFixture(
		t,
		allowJake,
		func(key *forgev1.ForgejoSSHKey) {
			registeredSSHKey(key)

			key.Namespace, key.Spec.ProviderNamespace = "argo", "forgejo"
			key.Status.UnauthorizedSince = &since
		},
	)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}

	peer := storedSSHKey(t, kube, req).DeepCopy()

	peer.Namespace, peer.Spec.ProviderNamespace = "forgejo", ""
	peer.Name, peer.ResourceVersion = "peer", ""
	peer.Status = forgev1.SSHKeyStatus{}

	if err := kube.Create(context.Background(), peer); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if forgejo.count("DELETE") != 0 {
		t.Fatalf("revoked a key a live peer declares: %v", forgejo.requests)
	}
}

// K21: an indeterminate observation (the provider cannot be read) resets the
// debounce and never revokes.
func TestSSHKeyIndeterminateObservationResetsDebounce_K21(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	r, kube, req, forgejo := sshKeyFixture(
		t,
		nil,
		func(key *forgev1.ForgejoSSHKey) {
			registeredSSHKey(key)

			key.Status.UnauthorizedSince = &since
		},
	)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}

	provider := &forgev1.ForgejoProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "code-jakeschurch",
			Namespace: "forgejo",
		},
	}
	if err := kube.Delete(context.Background(), provider); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	stored := storedSSHKey(t, kube, req)
	if stored.Status.UnauthorizedSince != nil || forgejo.count("DELETE") != 0 {
		t.Fatalf(
			"unauthorizedSince=%v requests=%v",
			stored.Status.UnauthorizedSince,
			forgejo.requests,
		)
	}
}

// allowSSH lets the provider in objects manage jake's SSH keys.
func allowSSH(objects []client.Object) []client.Object {
	for _, object := range objects {
		if provider, ok := object.(*forgev1.ForgejoProvider); ok {
			provider.Spec.SSHKeys = &forgev1.SSHKeyPolicy{
				AllowedUsers: []string{"jake"},
			}
		}
	}

	return objects
}

// A peer whose provider cannot be read can never adopt the remote object, so
// it must not keep a Delete-policy CR from deleting it.
func TestDeleteIgnoresUnresolvedPeer_K4(t *testing.T) {
	for _, kind := range lifecycleKinds() {
		t.Run(kind.name, func(t *testing.T) {
			peer := kind.object(forgev1.DeletionPolicyDelete, "")
			peer.SetName("y")
			peer.SetDeletionTimestamp(nil)
			peer.SetFinalizers(nil)
			setProviderRef(peer, "bogus")

			objects := append(
				allowSSH(
					lifecycleProvider("forgejo", "http://forgejo.invalid"),
				),
				kind.object(forgev1.DeletionPolicyDelete, "7"),
				peer,
			)
			kube := lifecycleKube(objects...)
			transport, requests := recordingForgejo(
				func(string, string) (int, string) { return http.StatusOK, "{}" },
			)

			if _, err := kind.reconciler(kube, transport).
				Reconcile(context.Background(), lifecycleRequest); err != nil {
				t.Fatal(err)
			}

			if len(*requests) == 0 {
				t.Fatal("an unresolvable peer blocked the remote delete")
			}
		})
	}
}

func setProviderRef(object client.Object, ref string) {
	switch v := object.(type) {
	case *forgev1.ForgejoSSHKey:
		v.Spec.ProviderRef = ref

	case *forgev1.ForgejoOrganization:
		v.Spec.ProviderRef = ref

	case *forgev1.ForgejoRepository:
		v.Spec.ProviderRef = ref

	case *forgev1.ForgejoTeam:
		v.Spec.ProviderRef = ref
	}
}

// K21: two CRs declaring one key must not keep each other's key alive once
// the user leaves sshKeys.allowedUsers: neither may use the provider.
func TestSSHKeyRevokedDespiteUnauthorizedPeer_K21(t *testing.T) {
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	r, kube, req, forgejo := sshKeyFixture(
		t,
		&forgev1.SSHKeyPolicy{AllowedUsers: []string{"someone-else"}},
		func(key *forgev1.ForgejoSSHKey) {
			registeredSSHKey(key)

			key.Status.UnauthorizedSince = &since
		},
	)
	forgejo.keys = []remoteSSHKey{{ID: 41, Fingerprint: signingKeyFingerprint}}

	peer := storedSSHKey(t, kube, req).DeepCopy()

	peer.Name, peer.ResourceVersion = "peer", ""
	if err := kube.Create(context.Background(), peer); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if forgejo.count("DELETE user/keys/41") != 1 {
		t.Fatalf("key kept by an unauthorized peer: %v", forgejo.requests)
	}
}

// allowNamespaces sets the provider-wide allowlist on the provider in objects.
func allowNamespaces(
	objects []client.Object,
	namespaces ...string,
) []client.Object {
	for _, object := range objects {
		if provider, ok := object.(*forgev1.ForgejoProvider); ok {
			provider.Spec.AllowedNamespaces = namespaces
		}
	}

	return objects
}

// K5: a CR may only use a provider in another namespace when that provider
// lists the CR's namespace; otherwise no request reaches Forgejo.
func TestProviderNamespaceRequiresOptIn_K5(t *testing.T) {
	if !enforceProviderNamespaces {
		t.Skip("K5 refusal ships disabled; providers list namespaces first")
	}

	cases := []struct {
		name          string
		namespace     string
		allowed       []string
		isReadyWanted bool
	}{
		{
			name:          "cross-namespace unlisted",
			namespace:     "argo",
			isReadyWanted: false,
		},
		{
			name:          "cross-namespace listed",
			namespace:     "argo",
			allowed:       []string{"argo"},
			isReadyWanted: true,
		},
		{name: "same namespace", namespace: "forgejo", isReadyWanted: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := claimRepo(tc.namespace, "repo", "forgejo", time.Now())
			objects := allowNamespaces(
				lifecycleProvider("forgejo", "http://forgejo.invalid"),
				tc.allowed...)
			kube := lifecycleKube(append(objects, repo)...)
			transport, requests := recordingForgejo(
				func(string, string) (int, string) { return http.StatusOK, `{"id":5}` },
			)
			r := &RepositoryReconciler{
				Reconciler{Client: kube, Transport: transport},
			}

			if _, err := r.Reconcile(
				context.Background(),
				requestFor(repo),
			); err != nil {
				t.Fatal(err)
			}

			ready := readyOf(t, kube, repo)
			isReady := ready.Status == metav1.ConditionTrue

			if isReady != tc.isReadyWanted {
				t.Fatalf("ready=%+v, want ready=%t", ready, tc.isReadyWanted)
			}

			isRefused := ready.Reason == "ProviderNotAuthorized" &&
				len(*requests) == 0
			if !tc.isReadyWanted && !isRefused {
				t.Fatalf("reason=%s requests=%v", ready.Reason, *requests)
			}
		})
	}
}

// K5: an unauthorized Delete-policy CR keeps its finalizer and says why.
func TestUnauthorizedProviderBlocksDelete_K5(t *testing.T) {
	if !enforceProviderNamespaces {
		t.Skip("K5 refusal ships disabled; providers list namespaces first")
	}

	now := metav1.Now()
	repo := claimRepo("argo", "repo", "forgejo", time.Now())
	repo.Finalizers = []string{finalizer}
	repo.DeletionTimestamp = &now
	repo.Spec.DeletionPolicy = forgev1.DeletionPolicyDelete
	repo.Status.RemoteID = "5"
	kube := lifecycleKube(
		append(lifecycleProvider("forgejo", "http://forgejo.invalid"), repo)...)
	transport, requests := recordingForgejo(
		func(string, string) (int, string) { return http.StatusNoContent, "" },
	)
	r := &RepositoryReconciler{Reconciler{Client: kube, Transport: transport}}

	if _, err := r.Reconcile(
		context.Background(),
		requestFor(repo),
	); err == nil {
		t.Fatal("unauthorized Delete must back off")
	}

	ready := readyOf(t, kube, repo)
	isBlocked := ready.Reason == "ProviderUnavailable" && len(*requests) == 0

	if !isBlocked {
		t.Fatalf("ready=%+v requests=%v", ready, *requests)
	}
}
