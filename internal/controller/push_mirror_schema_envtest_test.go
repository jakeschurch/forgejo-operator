package controller

import (
	"context"
	"os"
	"strings"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Forgejo 15 has no API to edit a push mirror, so an interval or syncOnCommit
// change could never be applied: the CRD refuses it instead of reporting Ready.
func TestPushMirrorScheduleIsImmutable_K24(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is not set")
	}

	environment := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../config/crd/bases"},
		ErrorIfCRDPathMissing: true,
	}

	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = forgev1.AddToScheme(scheme)

	kube, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	for name, mutate := range map[string]func(*forgev1.PushMirrorSpec){
		"interval":       func(s *forgev1.PushMirrorSpec) { s.Interval = "10m" },
		"interval unset": func(s *forgev1.PushMirrorSpec) { s.Interval = "" },
		"syncOnCommit":   func(s *forgev1.PushMirrorSpec) { s.SyncOnCommit = false },
	} {
		mirror := pushMirrorSchemaObject(
			strings.ToLower(strings.ReplaceAll(name, " ", "-")),
		)
		if err := kube.Create(ctx, mirror); err != nil {
			t.Fatal(err)
		}

		mutate(&mirror.Spec)

		err := kube.Update(ctx, mirror)
		if err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatalf("%s: change was admitted: %v", name, err)
		}
	}

	// Unrelated edits still pass, including on a mirror without a schedule.
	mirror := pushMirrorSchemaObject("unset")
	mirror.Spec.Interval, mirror.Spec.SyncOnCommit = "", false

	if err := kube.Create(ctx, mirror); err != nil {
		t.Fatal(err)
	}

	mirror.Spec.RemoteUsername = "x-access-token"
	if err := kube.Update(ctx, mirror); err != nil {
		t.Fatalf("unrelated edit refused: %v", err)
	}
}

func pushMirrorSchemaObject(name string) *forgev1.ForgejoPushMirror {
	return &forgev1.ForgejoPushMirror{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: forgev1.PushMirrorSpec{
			CommonSpec:     forgev1.CommonSpec{ProviderRef: "default"},
			Owner:          "jake",
			Repository:     "homelab",
			DestinationURL: "https://github.com/jakeschurch/homelab.git",
			Interval:       "8h",
			SyncOnCommit:   true,
			CredentialsSecretRef: corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: "mirror-token",
				},
				Key: "token",
			},
		},
	}
}
