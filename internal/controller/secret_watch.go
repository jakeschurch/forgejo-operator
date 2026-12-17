package controller

import (
	"errors"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
)

// Register each filtered cache with the manager's cache group so both
// replicas start watching before the controller's warm standby starts.
type secretWatch struct{ cache.Cache }

func (s secretWatch) GetCache() cache.Cache { return s.Cache }

func watchNamespaces(ref string) (map[string]cache.Config, error) {
	ns, name, ok := strings.Cut(ref, "/")
	if !ok || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Subdomain(name)) > 0 {
		return nil, errors.New("expected a namespace/name pair")
	}
	return map[string]cache.Config{
		ns: {FieldSelector: fields.OneTermEqualSelector("metadata.name", name)},
	}, nil
}

func newSecretWatch(m ctrl.Manager, ref string) (cache.Cache, error) {
	namespaces, err := watchNamespaces(ref)
	if err != nil {
		return nil, err
	}
	scoped, err := cache.New(m.GetConfig(), cache.Options{
		HTTPClient:        m.GetHTTPClient(),
		Mapper:            m.GetRESTMapper(),
		Scheme:            m.GetScheme(),
		DefaultNamespaces: namespaces,
	})
	if err != nil {
		return nil, fmt.Errorf("create filtered cache: %w", err)
	}
	if err := m.Add(secretWatch{scoped}); err != nil {
		return nil, fmt.Errorf("register filtered cache: %w", err)
	}
	return scoped, nil
}
