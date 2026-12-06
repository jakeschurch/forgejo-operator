package controller

import (
	"os"
	"path/filepath"
	"testing"

	"sigs.k8s.io/yaml"
)

// crdSchema loads a generated CRD's served openAPIV3Schema from config/crd/bases.
func crdSchema(t *testing.T, file string) map[string]any {
	t.Helper()

	data, err := os.ReadFile(
		filepath.Join("..", "..", "config", "crd", "bases", file),
	)
	// The package build's source is Go-only; the flake testReport ships the
	// CRDs and sets FORGEJO_OPERATOR_REQUIRE_CRDS so CI cannot skip this.
	if os.IsNotExist(err) && os.Getenv("FORGEJO_OPERATOR_REQUIRE_CRDS") == "" {
		t.Skip("config/crd/bases is not in this source tree")
	}

	if err != nil {
		t.Fatal(err)
	}

	var crd map[string]any

	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}

	versions, _ := crd["spec"].(map[string]any)["versions"].([]any)

	return versions[0].(map[string]any)["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)
}

// schemaProp walks properties.a.properties.b... to a field's schema.
func schemaProp(
	t *testing.T,
	node map[string]any,
	path ...string,
) map[string]any {
	t.Helper()

	for _, p := range path {
		props, _ := node["properties"].(map[string]any)

		next, ok := props[p].(map[string]any)
		if !ok {
			t.Fatalf("schema has no property %q (path %v)", p, path)
		}

		node = next
	}

	return node
}

// Without envtest (CI) the generated CRDs must still carry duration rules, or an
// unparseable string such as "90d" reaches the informer and crashes decoding.
func TestCRDDurationFieldsHaveValidation_K14(t *testing.T) {
	for _, tc := range []struct {
		file string
		path []string
	}{
		{"forgejo.jakeschurch.com_forgejoproviders.yaml", []string{"spec", "requestTimeout"}},
		{"forgejo.jakeschurch.com_forgejogpgkeys.yaml", []string{"spec", "rotation", "after"}},
		{"forgejo.jakeschurch.com_forgejogpgkeys.yaml", []string{"spec", "rotation", "gracePeriod"}},
	} {
		field := schemaProp(t, crdSchema(t, tc.file), tc.path...)

		rules, _ := field["x-kubernetes-validations"].([]any)
		if len(rules) == 0 {
			t.Errorf(
				"%s %v has no x-kubernetes-validations duration rule",
				tc.file,
				tc.path,
			)
		}
	}
}
