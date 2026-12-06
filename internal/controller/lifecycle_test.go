package controller

import (
	"context"
	"net/http"
	"strings"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// lifecycleProvider returns a provider and its token Secret in namespace.
func lifecycleProvider(namespace, name, url string) []client.Object {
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
		WithStatusSubresource(&forgev1.ForgejoOrganization{}, &forgev1.ForgejoRepository{}, &forgev1.ForgejoTeam{}, &forgev1.ForgejoCollaborator{}, &forgev1.ForgejoSSHKey{}).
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
				lifecycleProvider("forgejo", "code", "http://forgejo.invalid"),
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
				lifecycleProvider("forgejo", "code", "http://forgejo.invalid"),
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
