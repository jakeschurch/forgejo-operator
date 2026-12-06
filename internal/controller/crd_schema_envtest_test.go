package controller

import (
	"context"
	"fmt"
	"os"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// startSchemaEnv boots a bare control plane with the CRDs, to exercise the
// OpenAPI/CEL validation the apiserver enforces and fake clients cannot.
func startSchemaEnv(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is not set")
	}
	environment := &envtest.Environment{CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	kube, err := client.New(config, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return kube
}

func schemaObject(kind, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetAPIVersion("forgejo.jakeschurch.com/v1alpha1")
	u.SetKind(kind)
	u.SetNamespace("default")
	u.SetName(name)
	return u
}

func mergeSpec(base map[string]any, overlay map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}

func wantInvalid(t *testing.T, what string, err error) {
	t.Helper()
	if !apierrors.IsInvalid(err) {
		t.Errorf("%s: want Invalid, got %v", what, err)
	}
}

func TestCRDDurationValidationEnvtest_K14(t *testing.T) {
	kube := startSchemaEnv(t)
	provider := map[string]any{"url": "https://forgejo.invalid", "tokenSecretRef": map[string]any{"name": "t", "key": "token"}}
	gpg := map[string]any{"providerRef": "p", "user": "u", "identity": map[string]any{"name": "N", "email": "e@example.test"}, "secretRef": map[string]any{"name": "s"}}
	cases := []struct {
		kind, field string
		value       any
		valid       bool
	}{
		{"ForgejoProvider", "requestTimeout", "15s", true},
		{"ForgejoProvider", "requestTimeout", "5m", true},
		{"ForgejoProvider", "requestTimeout", "1m30s", true},
		{"ForgejoProvider", "requestTimeout", "0s", true}, // what a typed Go client sends for unset
		{"ForgejoProvider", "requestTimeout", "90d", false},
		{"ForgejoProvider", "requestTimeout", "30sec", false},
		{"ForgejoProvider", "requestTimeout", "6m", false},
		{"ForgejoProvider", "requestTimeout", "-5s", false},
		{"ForgejoProvider", "requestTimeout", "", false},
		{"ForgejoProvider", "requestTimeout", "abc", false},
		{"ForgejoProvider", "requestTimeout", int64(30), false},
		{"ForgejoGPGKey", "after", "2160h", true},
		{"ForgejoGPGKey", "after", "2160h0m0s", true},
		{"ForgejoGPGKey", "after", "1h30m", true},
		{"ForgejoGPGKey", "after", "90d", false},
		{"ForgejoGPGKey", "after", "30sec", false},
		{"ForgejoGPGKey", "after", "59m", false},
		{"ForgejoGPGKey", "after", "0s", false},
		{"ForgejoGPGKey", "after", "-1h", false},
		{"ForgejoGPGKey", "after", "", false},
		{"ForgejoGPGKey", "gracePeriod", "336h", true},
		{"ForgejoGPGKey", "gracePeriod", "1m", true},
		{"ForgejoGPGKey", "gracePeriod", "2160h0m0s", true},
		{"ForgejoGPGKey", "gracePeriod", "90d", false},
		{"ForgejoGPGKey", "gracePeriod", "30sec", false},
		{"ForgejoGPGKey", "gracePeriod", "59s", false},
		{"ForgejoGPGKey", "gracePeriod", "0s", false},
		{"ForgejoGPGKey", "gracePeriod", "", false},
	}
	for i, tc := range cases {
		spec := mergeSpec(provider, nil)
		if tc.kind == "ForgejoGPGKey" {
			spec = mergeSpec(gpg, map[string]any{"rotation": map[string]any{tc.field: tc.value}})
		} else {
			spec[tc.field] = tc.value
		}

		err := kube.Create(context.Background(), schemaObject(tc.kind, fmt.Sprintf("d%d", i), spec))
		if tc.valid && err != nil {
			t.Errorf("%s.%s=%v rejected: %v", tc.kind, tc.field, tc.value, err)
		} else if !tc.valid {
			wantInvalid(t, fmt.Sprintf("%s.%s=%v", tc.kind, tc.field, tc.value), err)
		}
	}
}
