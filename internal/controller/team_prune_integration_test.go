package controller

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const pruneOrg = "prune-org"

func pruneTeam(t *testing.T, api *forgeapi.Client, name string) int64 {
	t.Helper()

	var created struct {
		ID int64 `json:"id"`
	}

	err := api.Do(context.Background(), http.MethodPost,
		"orgs/"+pruneOrg+"/teams", map[string]any{
			"name": name, "permission": "read", "units": []string{"repo.code"},
		}, &created)
	if err != nil {
		t.Fatal(err)
	}

	return created.ID
}

func mustDo(t *testing.T, api *forgeapi.Client, method, path string) {
	t.Helper()

	if err := api.Do(context.Background(), method, path, nil, nil); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
}

func teamRepos(t *testing.T, api *forgeapi.Client, id int64) []string {
	t.Helper()

	var repos []struct {
		Name string `json:"name"`
	}

	path := "teams/" + strconv.FormatInt(id, 10) + "/repos?limit=50"
	if err := api.Do(
		context.Background(),
		http.MethodGet,
		path,
		nil,
		&repos,
	); err != nil {
		t.Fatal(err)
	}

	names := []string{}
	for _, repo := range repos {
		names = append(names, repo.Name)
	}

	slices.Sort(names)

	return names
}

func isTeamMember(
	t *testing.T,
	api *forgeapi.Client,
	id int64,
	user string,
) bool {
	t.Helper()

	path := "teams/" + strconv.FormatInt(id, 10) + "/members/" + user

	err := api.Do(context.Background(), http.MethodGet, path, nil, nil)
	if err == nil {
		return true
	}

	if apiStatus(t, err) != http.StatusNotFound {
		t.Fatal(err)
	}

	return false
}

// Contract: collections are pruned only with prune: true.
func TestIntegrationPrune_K28(t *testing.T) {
	f := startForgejo(t)
	harness := newOperatorHarness(t, f)
	api := f.client(t, f.providerToken)
	ctx := context.Background()
	reconciler := &managedReconciler{
		Reconciler: Reconciler{Client: harness.kube},
	}

	err := api.Do(ctx, http.MethodPost, "orgs",
		map[string]any{"username": pruneOrg}, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, repo := range []string{"kept", "extra"} {
		err := api.Do(ctx, http.MethodPost, "orgs/"+pruneOrg+"/repos",
			map[string]any{"name": repo}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("team repositories", func(t *testing.T) {
		id := pruneTeam(t, api, "readers")
		base := "teams/" + strconv.FormatInt(id, 10) + "/repos/" + pruneOrg
		mustDo(t, api, http.MethodPut, base+"/extra")

		team := &forgev1.ForgejoTeam{
			ObjectMeta: metav1.ObjectMeta{
				Name: "readers", Namespace: integrationNamespace,
			},
			Spec: forgev1.TeamSpec{
				CommonSpec:   forgev1.CommonSpec{ProviderRef: "default"},
				Organization: pruneOrg, Name: "readers", Permission: "read",
				Units:        []string{"repo.code"},
				Repositories: []string{"Kept"},
			},
		}

		for _, prune := range []bool{false, true} {
			team.Spec.Prune = prune
			if _, err := reconciler.reconcile(ctx, api, team); err != nil {
				t.Fatal(err)
			}

			want := []string{"kept"}
			if !prune {
				want = []string{"extra", "kept"}
			}

			if got := teamRepos(t, api, id); !slices.Equal(got, want) {
				t.Fatalf("prune=%v: team repos %v, want %v", prune, got, want)
			}
		}
	})

	t.Run("membership teams", func(t *testing.T) {
		const user = "pruned-member"

		f.createUser(t, user)

		declared := pruneTeam(t, api, "declared")
		other := pruneTeam(t, api, "other")
		mustDo(t, api, http.MethodPut,
			"teams/"+strconv.FormatInt(other, 10)+"/members/"+user)

		membership := &forgev1.ForgejoMembership{
			ObjectMeta: metav1.ObjectMeta{
				Name: user, Namespace: integrationNamespace,
			},
			Spec: forgev1.MembershipSpec{
				CommonSpec:   forgev1.CommonSpec{ProviderRef: "default"},
				Organization: pruneOrg, Username: user,
				Teams: []string{"declared"},
			},
		}

		for _, prune := range []bool{false, true} {
			membership.Spec.Prune = prune
			if _, err := reconciler.reconcile(
				ctx,
				api,
				membership,
			); err != nil {
				t.Fatal(err)
			}

			if !isTeamMember(t, api, declared, user) {
				t.Fatalf("prune=%v: not a member of the declared team", prune)
			}

			if isTeamMember(t, api, other, user) == prune {
				t.Fatalf("prune=%v: undeclared team membership wrong", prune)
			}
		}
	})
}
