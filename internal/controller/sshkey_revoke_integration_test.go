package controller

import (
	"context"
	"net/http"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// K21 against a real Forgejo: promoting the key's user to site administrator
// revokes the registered key on the next reconcile, through the same
// Sudo-as-user DELETE (Forgejo allows sudo to an administrator target).
func TestIntegrationForgejoSSHKeyRevokedOnAdminPromotion_K21(t *testing.T) {
	f := startForgejo(t)
	f.createUser(t, "jake")

	h := newOperatorHarness(t, f)
	ctx := context.Background()

	var provider forgev1.ForgejoProvider

	if err := h.kube.Get(
		ctx,
		client.ObjectKey{Namespace: integrationNamespace, Name: "default"},
		&provider,
	); err != nil {
		t.Fatal(err)
	}

	provider.Spec.SSHKeys = &forgev1.SSHKeyPolicy{
		AllowedUsers: []string{"jake"},
	}
	if err := h.kube.Update(ctx, &provider); err != nil {
		t.Fatal(err)
	}

	key := &forgev1.ForgejoSSHKey{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "jake",
			Namespace: integrationNamespace,
		},
		Spec: forgev1.SSHKeySpec{
			ProviderRef:    "default",
			User:           "jake",
			Title:          "git signing key",
			PublicKey:      signingKey,
			DeletionPolicy: forgev1.DeletionPolicyOrphan,
		},
	}
	if err := h.kube.Create(ctx, key); err != nil {
		t.Fatal(err)
	}

	r := &SSHKeyReconciler{
		Reconciler: Reconciler{Client: h.kube, Transport: statusLog{t}},
	}
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(key)}

	if _, err := r.Reconcile(ctx, request); err != nil {
		t.Fatal(err)
	}

	api := f.client(t, f.providerToken)

	remote, err := findSSHKey(ctx, api, "jake", signingKeyFingerprint)
	if err != nil {
		t.Fatal(err)
	}

	if remote == nil {
		t.Fatal("key not registered")
	}

	promote := map[string]any{
		"admin":      true,
		"login_name": "jake",
		"source_id":  0,
	}
	if err := api.Do(
		ctx,
		http.MethodPatch,
		"admin/users/jake",
		promote,
		nil,
	); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(ctx, request); err != nil {
		t.Fatal(err)
	}

	remote, err = findSSHKey(ctx, api, "jake", signingKeyFingerprint)
	if err != nil {
		t.Fatal(err)
	}

	if remote != nil {
		t.Fatalf("admin promotion did not revoke key %d", remote.ID)
	}

	if err := h.kube.Get(ctx, request.NamespacedName, key); err != nil {
		t.Fatal(err)
	}

	if key.Status.RemoteID != "" {
		t.Fatalf("remoteID %q kept after revocation", key.Status.RemoteID)
	}
}
