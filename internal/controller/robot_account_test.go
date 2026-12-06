package controller

import (
	"context"
	"net/http"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// An existing non-admin user is adopted read-only: pushing the tenant's
// Secret password to it would hand the tenant someone else's account.
func TestRobotPasswordPushedOnlyForManagedUsers_K9(t *testing.T) {
	cases := []struct {
		name          string
		isCreatedUser bool
		annotations   map[string]string
		shouldPatch   bool
	}{
		{name: "adopted user without opt-in", shouldPatch: false},
		{name: "operator-created user", isCreatedUser: true, shouldPatch: true},
		{
			name:        "adopted user with opt-in annotation",
			annotations: map[string]string{managePasswordAnnotation: "true"},
			shouldPatch: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			_ = corev1.AddToScheme(scheme)
			_ = forgev1.AddToScheme(scheme)

			robot := &forgev1.ForgejoRobotAccount{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "alice",
					Namespace:   "argo",
					Annotations: tc.annotations,
				},
				Spec: forgev1.RobotAccountSpec{
					CommonSpec: forgev1.CommonSpec{ProviderRef: "default"},
					Username:   "alice",
				},
				Status: forgev1.RobotAccountStatus{
					CreatedUser: tc.isCreatedUser,
				},
			}
			kube := fake.NewClientBuilder().WithScheme(scheme).Build()

			patched := false
			transport := roundTripFunc(func(
				r *http.Request,
			) (*http.Response, error) {
				if r.Method == http.MethodPatch {
					patched = true
					return response(http.StatusOK, `{}`), nil
				}

				return response(http.StatusOK, `{"id":5,"is_admin":false}`), nil
			})
			api, _ := forgeapi.New("https://forgejo.invalid", "admin",
				forgeapi.WithHTTPClient(&http.Client{Transport: transport}),
				forgeapi.WithRetries(0))

			reconciler := managedReconciler{
				Reconciler: Reconciler{Client: kube},
			}

			id, err := reconciler.reconcile(context.Background(), api, robot)
			if err != nil {
				t.Fatal(err)
			}

			if id != "5" || patched != tc.shouldPatch {
				t.Fatalf(
					"id=%q patched=%v, want patched=%v",
					id,
					patched,
					tc.shouldPatch,
				)
			}
		})
	}
}
