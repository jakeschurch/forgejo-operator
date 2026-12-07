package controller

import (
	"context"
	"fmt"
	"os"
	"strings"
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

	kube, err := client.New(config, client.Options{})
	if err != nil {
		t.Fatal(err)
	}

	return kube
}

func schemaObject(
	kind, name string,
	spec map[string]any,
) *unstructured.Unstructured {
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
	provider := map[string]any{
		"url":            "https://forgejo.invalid",
		"tokenSecretRef": map[string]any{"name": "t", "key": "token"},
	}
	gpg := map[string]any{
		"providerRef": "p",
		"user":        "u",
		"identity":    map[string]any{"name": "N", "email": "e@example.test"},
		"secretRef":   map[string]any{"name": "s"},
	}

	cases := []struct {
		kind, field string
		value       any
		valid       bool
	}{
		{"ForgejoProvider", "requestTimeout", "15s", true},
		{"ForgejoProvider", "requestTimeout", "5m", true},
		{"ForgejoProvider", "requestTimeout", "1m30s", true},
		{
			"ForgejoProvider",
			"requestTimeout",
			"0s",
			true,
		}, // what a typed Go client sends for unset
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
			spec = mergeSpec(
				gpg,
				map[string]any{"rotation": map[string]any{tc.field: tc.value}},
			)
		} else {
			spec[tc.field] = tc.value
		}

		err := kube.Create(
			context.Background(),
			schemaObject(tc.kind, fmt.Sprintf("d%d", i), spec),
		)
		if tc.valid && err != nil {
			t.Errorf("%s.%s=%v rejected: %v", tc.kind, tc.field, tc.value, err)
		} else if !tc.valid {
			wantInvalid(
				t,
				fmt.Sprintf("%s.%s=%v", tc.kind, tc.field, tc.value),
				err,
			)
		}
	}
}

// commonKinds lists every CommonSpec kind with the minimal spec the schema requires.
func commonKinds() map[string]map[string]any {
	secret := map[string]any{"name": "s", "key": "k"}

	return map[string]map[string]any{
		"ForgejoOrganization": {"name": "o"},
		"ForgejoTeam":         {"organization": "o", "name": "t"},
		"ForgejoMembership":   {"organization": "o", "username": "u"},
		"ForgejoRobotAccount": {"username": "u"},
		"ForgejoAccessToken":  {"username": "u", "name": "n"},
		"ForgejoRepository":   {"owner": "o", "name": "r"},
		"ForgejoCollaborator": {
			"owner":      "o",
			"repository": "r",
			"username":   "u",
			"permission": "read",
		},
		"ForgejoDeployKey": {
			"owner":              "o",
			"repository":         "r",
			"title":              "t",
			"publicKeySecretRef": secret,
		},
		"ForgejoWebhook": {
			"owner": "o",
			"url":   "https://hook.invalid",
		}, // org-level: no repository
		"ForgejoPushMirror": {
			"owner":                "o",
			"repository":           "r",
			"destinationURL":       "https://dst.invalid/r.git",
			"credentialsSecretRef": secret,
		},
		"ForgejoBranchProtection": {
			"owner":      "o",
			"repository": "r",
			"branch":     "main",
		},
		"ForgejoTagProtection": {
			"owner":      "o",
			"repository": "r",
			"pattern":    "v*",
		},
		"ForgejoLabel": {
			"owner": "o",
			"name":  "l",
			"color": "ffffff",
		}, // org-level: no repository
	}
}

// updateSpec re-reads an object and applies edit to its spec before Update.
func updateSpec(
	kube client.Client,
	u *unstructured.Unstructured,
	edit func(spec map[string]any),
) error {
	cur := u.DeepCopy()
	if err := kube.Get(
		context.Background(),
		client.ObjectKeyFromObject(u),
		cur,
	); err != nil {
		return err
	}

	spec, _ := cur.Object["spec"].(map[string]any)
	edit(spec)

	return kube.Update(context.Background(), cur)
}

func TestCRDProviderNamespaceImmutableEnvtest_K15(t *testing.T) {
	kube := startSchemaEnv(t)

	for kind, required := range commonKinds() {
		checkProviderNamespaceImmutable(t, kube, kind, required, "argo")
		checkProviderNamespaceImmutable(t, kube, kind, required, "")
	}
}

// checkProviderNamespaceImmutable creates kind with providerNamespace set to
// namespace (unset when empty) and tries to change it.
func checkProviderNamespaceImmutable(
	t *testing.T,
	kube client.Client,
	kind string,
	required map[string]any,
	namespace string,
) {
	t.Helper()

	spec := mergeSpec(required, map[string]any{"providerRef": "p"})
	if namespace != "" {
		spec["providerNamespace"] = namespace
	}

	label := fmt.Sprintf("%s providerNamespace=%q", kind, namespace)
	u := schemaObject(
		kind,
		fmt.Sprintf("k15-%s-%d", strings.ToLower(kind), len(namespace)),
		spec,
	)

	if err := kube.Create(context.Background(), u); err != nil {
		t.Fatalf("%s create: %v", label, err)
	}

	// An edit that leaves identity alone must be accepted, including on
	// org-level webhooks and labels, whose optional repository is unset.
	if err := updateSpec(
		kube,
		u,
		func(s map[string]any) { s["prune"] = true },
	); err != nil {
		t.Errorf("%s: unrelated edit rejected: %v", label, err)
	}

	wantInvalid(
		t,
		label+" change",
		updateSpec(
			kube,
			u,
			func(s map[string]any) { s["providerNamespace"] = "forgejo" },
		),
	)

	if namespace != "" {
		wantInvalid(
			t,
			label+" remove",
			updateSpec(
				kube,
				u,
				func(s map[string]any) { delete(s, "providerNamespace") },
			),
		)
	}
}

func TestCRDVisibilityEnumEnvtest_K16(t *testing.T) {
	kube := startSchemaEnv(t)
	cases := []struct {
		kind, value string
		valid       bool
	}{
		{"ForgejoRepository", "public", true},
		{"ForgejoRepository", "private", true},
		{"ForgejoRepository", "Private", false},
		{"ForgejoRepository", "limited", false},
		{"ForgejoRepository", "", false},
		{"ForgejoOrganization", "public", true},
		{"ForgejoOrganization", "limited", true},
		{"ForgejoOrganization", "private", true},
		{"ForgejoOrganization", "Private", false},
		{"ForgejoOrganization", "internal", false},
	}

	for i, tc := range cases {
		spec := mergeSpec(
			commonKinds()[tc.kind],
			map[string]any{"providerRef": "p", "visibility": tc.value},
		)
		err := kube.Create(
			context.Background(),
			schemaObject(tc.kind, fmt.Sprintf("v%d", i), spec),
		)

		if tc.valid && err != nil {
			t.Errorf("%s visibility=%q rejected: %v", tc.kind, tc.value, err)
		} else if !tc.valid {
			wantInvalid(
				t,
				fmt.Sprintf("%s visibility=%q", tc.kind, tc.value),
				err,
			)
		}
	}
}

func TestCRDDeployKeySourceImmutableEnvtest_K25(t *testing.T) {
	kube := startSchemaEnv(t)
	spec := mergeSpec(
		commonKinds()["ForgejoDeployKey"],
		map[string]any{"providerRef": "p"},
	)
	u := schemaObject("ForgejoDeployKey", "dk", spec)

	if err := kube.Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}

	if err := updateSpec(
		kube,
		u,
		func(s map[string]any) { s["readOnly"] = true },
	); err != nil {
		t.Errorf("unrelated edit rejected: %v", err)
	}

	wantInvalid(t, "secret name", updateSpec(kube, u, func(s map[string]any) {
		s["publicKeySecretRef"] = map[string]any{"name": "other", "key": "k"}
	}))
	wantInvalid(t, "secret key", updateSpec(kube, u, func(s map[string]any) {
		s["publicKeySecretRef"] = map[string]any{"name": "s", "key": "other"}
	}))
}

func TestCRDAccessTokenScopesSecretNameImmutableEnvtest_K27(t *testing.T) {
	kube := startSchemaEnv(t)
	base := mergeSpec(
		commonKinds()["ForgejoAccessToken"],
		map[string]any{"providerRef": "p"},
	)
	withBoth := schemaObject(
		"ForgejoAccessToken",
		"both",
		mergeSpec(
			base,
			map[string]any{
				"scopes":     []any{"read:repository"},
				"secretName": "tok",
			},
		),
	)
	bare := schemaObject("ForgejoAccessToken", "bare", base)

	for _, u := range []*unstructured.Unstructured{withBoth, bare} {
		if err := kube.Create(context.Background(), u); err != nil {
			t.Fatal(err)
		}

		if err := updateSpec(
			kube,
			u,
			func(s map[string]any) { s["rotationNonce"] = "n1" },
		); err != nil {
			t.Errorf("%s: rotationNonce edit rejected: %v", u.GetName(), err)
		}
	}

	wantInvalid(
		t,
		"scopes change",
		updateSpec(
			kube,
			withBoth,
			func(s map[string]any) { s["scopes"] = []any{"write:repository"} },
		),
	)
	wantInvalid(
		t,
		"scopes remove",
		updateSpec(
			kube,
			withBoth,
			func(s map[string]any) { delete(s, "scopes") },
		),
	)
	wantInvalid(
		t,
		"secretName change",
		updateSpec(
			kube,
			withBoth,
			func(s map[string]any) { s["secretName"] = "other" },
		),
	)
	wantInvalid(
		t,
		"secretName remove",
		updateSpec(
			kube,
			withBoth,
			func(s map[string]any) { delete(s, "secretName") },
		),
	)
	wantInvalid(
		t,
		"scopes add",
		updateSpec(
			kube,
			bare,
			func(s map[string]any) { s["scopes"] = []any{"read:repository"} },
		),
	)
	wantInvalid(
		t,
		"secretName add",
		updateSpec(
			kube,
			bare,
			func(s map[string]any) { s["secretName"] = "tok" },
		),
	)
}

// A typed client sends an undeclared pushAllowlistUsers as null (the field
// has no omitempty): the apiserver must accept and drop it, and must keep
// an explicit [] that clears the allowlist.
func TestCRDPushAllowlistNullVersusEmptyEnvtest_K31(t *testing.T) {
	kube := startSchemaEnv(t)
	base := mergeSpec(
		commonKinds()["ForgejoBranchProtection"],
		map[string]any{"providerRef": "p"},
	)

	for name, value := range map[string]any{"null": nil, "empty": []any{}} {
		u := schemaObject(
			"ForgejoBranchProtection",
			name,
			mergeSpec(base, map[string]any{"pushAllowlistUsers": value}),
		)
		if err := kube.Create(context.Background(), u); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		stored, isFound, _ := unstructured.NestedFieldNoCopy(
			u.Object, "spec", "pushAllowlistUsers",
		)

		isDeclared := value != nil
		if isDeclared != isFound || isDeclared && stored == nil {
			t.Errorf("%s: stored=%#v found=%v", name, stored, isFound)
		}
	}
}
