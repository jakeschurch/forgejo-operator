package controller

import (
	"testing"

	"k8s.io/apimachinery/pkg/fields"
)

func TestNamedSecretWatch(t *testing.T) {
	for _, ref := range []string{"", "name", "/all", "argo/", "*/all", "a/b/c", "a/b,other"} {
		if _, err := watchNamespaces(ref); err == nil {
			t.Errorf("accepted invalid watch %q", ref)
		}
	}
	scoped, err := watchNamespaces("argo/key")
	if err != nil || len(scoped) != 1 {
		t.Fatalf("unexpected watch configuration %v: %v", scoped, err)
	}
	filter := scoped["argo"].FieldSelector
	if filter == nil || !filter.Matches(fields.Set{"metadata.name": "key"}) ||
		filter.Matches(fields.Set{"metadata.name": "other"}) {
		t.Fatal("watch must include only the reviewed key")
	}
}
