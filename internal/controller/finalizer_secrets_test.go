package controller

import (
	"context"
	"errors"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	"github.com/jakeschurch/forgejo-operator/internal/credentials"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Ownership of a test Secret: whether it carries the operator marker.
const (
	ownedByOperator    = true
	notOwnedByOperator = false
)

func finalizerSecret(name string, isOwned bool) *corev1.Secret {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: "team-a",
	}}
	if isOwned {
		secret.Annotations = map[string]string{
			credentials.RotationNonceAnnotation: "",
		}
	}

	return secret
}

func secretExists(t *testing.T, r *managedReconciler, name string) bool {
	t.Helper()

	var secret corev1.Secret

	key := types.NamespacedName{Namespace: "team-a", Name: name}

	err := r.Get(context.Background(), key, &secret)
	if apierrors.IsNotFound(err) {
		return false
	}

	if err != nil {
		t.Fatal(err)
	}

	return true
}

// The Delete finalizer must only remove generated Secrets the operator owns.
func TestFinalizerKeepsUnownedGeneratedSecret_K7(t *testing.T) {
	team := &forgev1.ForgejoTeam{ObjectMeta: metav1.ObjectMeta{
		Name: "t", Namespace: "team-a",
	}}
	team.Status.GeneratedSecrets = []corev1.LocalObjectReference{
		{Name: "app-db"}, {Name: "t-generated"},
	}
	kube := lifecycleKube(
		team, finalizerSecret("app-db", notOwnedByOperator),
		finalizerSecret("t-generated", ownedByOperator),
	)
	r := &managedReconciler{Reconciler: Reconciler{Client: kube}}

	err := r.deleteRemoteAndSecrets(
		context.Background(), nil, team, &team.Status,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !secretExists(t, r, "app-db") {
		t.Fatal("finalizer deleted a Secret without the ownership marker")
	}

	if secretExists(t, r, "t-generated") {
		t.Fatal("finalizer kept an owned generated Secret")
	}
}

// An orphaned robot user keeps working, so its password Secret must stay too.
func TestFinalizerKeepsSecretsOfOrphanedRobot_K12(t *testing.T) {
	robot := &forgev1.ForgejoRobotAccount{ObjectMeta: metav1.ObjectMeta{
		Name: "bot", Namespace: "team-a",
	}}
	robot.Status.RemoteID = "7"
	robot.Status.GeneratedSecrets = []corev1.LocalObjectReference{
		{Name: "bot-password"},
	}
	kube := lifecycleKube(
		robot, finalizerSecret("bot-password", ownedByOperator),
	)
	r := &managedReconciler{Reconciler: Reconciler{Client: kube}}

	err := r.deleteRemoteAndSecrets(
		context.Background(), nil, robot, &robot.Status.CommonStatus,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !secretExists(t, r, "bot-password") {
		t.Fatal("password Secret of an orphaned robot user was deleted")
	}
}

// Ownership is per CR, not per operator: a second CR naming another CR's
// generated Secret must neither take it over nor delete it.
func TestSecretOwnershipIsPerResource_K7(t *testing.T) {
	first := &forgev1.ForgejoTeam{ObjectMeta: metav1.ObjectMeta{
		Name: "a", Namespace: "team-a",
	}}
	second := &forgev1.ForgejoTeam{ObjectMeta: metav1.ObjectMeta{
		Name: "b", Namespace: "team-a",
	}}
	second.Status.GeneratedSecrets = []corev1.LocalObjectReference{
		{Name: "shared"},
	}
	ctx := context.Background()
	r := &managedReconciler{Reconciler: Reconciler{Client: lifecycleKube()}}

	if _, err := r.generatedSecret(ctx, first, "shared", "v", ""); err != nil {
		t.Fatal(err)
	}

	_, err := r.generatedSecret(ctx, second, "shared", "v", "")

	var notOwned *secretNotOwnedError

	if !errors.As(err, &notOwned) {
		t.Fatalf("second CR took over the first CR's Secret: err=%v", err)
	}

	err = r.deleteRemoteAndSecrets(ctx, nil, second, &second.Status)
	if err != nil {
		t.Fatal(err)
	}

	if !secretExists(t, r, "shared") {
		t.Fatal("deleting the second CR deleted the first CR's Secret")
	}
}

// A Secret generated before owners were recorded is claimed by the first CR
// that writes it.
func TestLegacySecretIsStampedWithOwner_K7(t *testing.T) {
	team := &forgev1.ForgejoTeam{ObjectMeta: metav1.ObjectMeta{
		Name: "a", Namespace: "team-a",
	}}
	legacy := finalizerSecret("legacy", ownedByOperator)
	legacy.Data = map[string][]byte{"v": []byte("kept")}
	r := &managedReconciler{Reconciler: Reconciler{
		Client: lifecycleKube(legacy),
	}}
	ctx := context.Background()

	if _, err := r.generatedSecret(ctx, team, "legacy", "v", ""); err != nil {
		t.Fatal(err)
	}

	var stored corev1.Secret

	key := types.NamespacedName{Namespace: "team-a", Name: "legacy"}
	if err := r.Get(ctx, key, &stored); err != nil {
		t.Fatal(err)
	}

	if stored.Annotations[secretOwnerAnnotation] != "ForgejoTeam/a" ||
		string(stored.Data["v"]) != "kept" {
		t.Fatalf("annotations=%v", stored.Annotations)
	}
}
