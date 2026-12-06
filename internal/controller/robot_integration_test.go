package controller

import (
	"context"
	"net/http"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (h *operatorHarness) robotPasswordSecret(name string) string {
	h.t.Helper()

	var secret corev1.Secret

	if err := h.kube.Get(
		context.Background(),
		client.ObjectKey{
			Namespace: integrationNamespace,
			Name:      name + "-password",
		},
		&secret,
	); err != nil {
		h.t.Fatal(err)
	}

	return string(secret.Data["password"])
}

// A regenerated password Secret must reach Forgejo, or every robot token
// operation authenticates with a password Forgejo never received.
func TestIntegrationRobotPasswordRotationReachesForgejo_K9(t *testing.T) {
	f := startForgejo(t)
	h := newOperatorHarness(t, f)
	ctx := context.Background()

	h.createRobot("ci-pw", forgev1.DeletionPolicyOrphan)

	before := h.robotPasswordSecret("ci-pw")

	var minted struct {
		SHA1 string `json:"sha1"`
	}

	if err := f.client(t, "").
		DoBasic(ctx, http.MethodPost, "users/ci-pw/tokens", "ci-pw", before, map[string]any{"name": "earlier", "scopes": []string{"read:user"}}, &minted); err != nil {
		t.Fatal(err)
	}

	var robot forgev1.ForgejoRobotAccount

	if err := h.kube.Get(
		ctx,
		client.ObjectKey{Namespace: integrationNamespace, Name: "ci-pw"},
		&robot,
	); err != nil {
		t.Fatal(err)
	}

	robot.Spec.RotationNonce = "2"
	if err := h.kube.Update(ctx, &robot); err != nil {
		t.Fatal(err)
	}

	h.reconcileRobot("ci-pw")

	after := h.robotPasswordSecret("ci-pw")
	if after == before {
		t.Fatal("password Secret did not rotate")
	}

	if err := f.client(t, "").
		DoBasic(ctx, http.MethodGet, "user", "ci-pw", after, nil, nil); err != nil {
		t.Fatalf("robot cannot authenticate with the rotated password: %v", err)
	}

	if err := f.client(t, "").
		DoBasic(ctx, http.MethodGet, "user", "ci-pw", before, nil, nil); err == nil {
		t.Fatal("the old password still authenticates")
	}

	h.requireToken(minted.SHA1, "ci-pw")

	// Deleting the Secret regenerates it under the same nonce.
	if err := h.kube.Delete(
		ctx,
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ci-pw-password",
				Namespace: integrationNamespace,
			},
		},
	); err != nil {
		t.Fatal(err)
	}

	h.reconcileRobot("ci-pw")

	if err := f.client(t, "").
		DoBasic(ctx, http.MethodGet, "user", "ci-pw", h.robotPasswordSecret("ci-pw"), nil, nil); err != nil {
		t.Fatalf(
			"robot cannot authenticate after its password Secret was recreated: %v",
			err,
		)
	}
}

// Forgejo answers 400 to a token name already in use. With the token's Secret
// gone that name used to block every later mint forever.
func TestIntegrationRobotTokenSecretDeletedIsReminted_K10(t *testing.T) {
	f := startForgejo(t)
	h := newOperatorHarness(t, f)
	ctx := context.Background()

	h.createRobot("ci-lost", forgev1.DeletionPolicyOrphan)
	h.createToken(&forgev1.ForgejoAccessToken{
		ObjectMeta: metav1.ObjectMeta{Name: "lost"},
		Spec: forgev1.AccessTokenSpec{
			Username: "ci-lost", Name: "reader", SecretName: "lost-token",
		},
	})
	h.reconcileToken("lost")

	old := h.secretToken("lost-token")

	err := h.kube.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "lost-token", Namespace: integrationNamespace,
	}})
	if err != nil {
		t.Fatal(err)
	}

	h.reconcileToken("lost")
	h.requireReady("lost")

	next := h.secretToken("lost-token")
	h.requireToken(next, "ci-lost")
	h.requireRevoked(old)
}

func (h *operatorHarness) deleteRobot(name string) {
	h.t.Helper()

	ctx := context.Background()
	key := client.ObjectKey{Namespace: integrationNamespace, Name: name}

	var robot forgev1.ForgejoRobotAccount

	if err := h.kube.Get(ctx, key, &robot); err != nil {
		h.t.Fatal(err)
	}

	if err := h.kube.Delete(ctx, &robot); err != nil {
		h.t.Fatal(err)
	}

	h.reconcileRobot(name)

	if err := h.kube.Get(ctx, key, &robot); !apierrors.IsNotFound(err) {
		h.t.Fatalf("robot %s was not finalized: %v", name, err)
	}
}

func (f *forgejoInstance) userExists(t *testing.T, username string) bool {
	t.Helper()

	err := f.client(t, f.providerToken).
		Do(context.Background(), http.MethodGet, "users/"+username, nil, nil)
	if err == nil {
		return true
	}

	if apiStatus(t, err) != http.StatusNotFound {
		t.Fatal(err)
	}

	return false
}

// A robot CR may only delete a user the operator created; an existing user is
// adopted with Orphan semantics, and a site administrator is not adopted.
func TestIntegrationRobotAdoptionAndDeletion_K12(t *testing.T) {
	f := startForgejo(t)
	ctx := context.Background()

	t.Run("site administrator is refused", func(t *testing.T) {
		h := newOperatorHarness(t, f)
		f.createUser(t, "boss", "--admin")

		robot := &forgev1.ForgejoRobotAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name: "boss", Namespace: integrationNamespace,
			},
			Spec: forgev1.RobotAccountSpec{
				CommonSpec: forgev1.CommonSpec{
					ProviderRef:    "default",
					DeletionPolicy: forgev1.DeletionPolicyDelete,
				},
				Username: "boss",
			},
		}
		if err := h.kube.Create(ctx, robot); err != nil {
			t.Fatal(err)
		}

		h.reconcileRobot("boss")

		if err := h.kube.Get(
			ctx,
			client.ObjectKeyFromObject(robot),
			robot,
		); err != nil {
			t.Fatal(err)
		}

		ready := meta.FindStatusCondition(robot.Status.Conditions, "Ready")
		if ready == nil || ready.Reason != "AdoptionRefused" {
			t.Fatalf("ready=%+v", ready)
		}

		h.deleteRobot("boss")

		if !f.userExists(t, "boss") {
			t.Fatal("site administrator was deleted")
		}

		err := f.client(t, "").DoBasic(ctx, http.MethodGet, "user", "boss",
			integrationPassword, nil, nil)
		if err != nil {
			t.Fatalf("administrator password changed: %v", err)
		}
	})

	t.Run("adopted user is orphaned on Delete", func(t *testing.T) {
		h := newOperatorHarness(t, f)
		f.createUser(t, "alice")
		h.createRobot("alice", forgev1.DeletionPolicyDelete)

		err := f.client(t, "").DoBasic(ctx, http.MethodGet, "user", "alice",
			integrationPassword, nil, nil)
		if err != nil {
			t.Fatalf("adopted user's password changed: %v", err)
		}

		h.deleteRobot("alice")

		if !f.userExists(t, "alice") {
			t.Fatal("adopted user was deleted")
		}
	})

	t.Run("created user is deleted, also after a rotation", func(t *testing.T) {
		h := newOperatorHarness(t, f)
		h.createRobot("ci-made", forgev1.DeletionPolicyDelete)

		var robot forgev1.ForgejoRobotAccount

		key := client.ObjectKey{
			Namespace: integrationNamespace,
			Name:      "ci-made",
		}
		if err := h.kube.Get(ctx, key, &robot); err != nil {
			t.Fatal(err)
		}

		robot.Spec.RotationNonce = "2"
		if err := h.kube.Update(ctx, &robot); err != nil {
			t.Fatal(err)
		}

		h.reconcileRobot("ci-made")
		h.deleteRobot("ci-made")

		if f.userExists(t, "ci-made") {
			t.Fatal("operator-created user survived Delete")
		}
	})
}
