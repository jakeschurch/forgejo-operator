package controller

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
)

// Membership prune must never take an org owner out of Owners: losing the
// last owner is refused by Forgejo (and loops Degraded), and any other loss
// silently demotes an administrator of the organization.
func TestMembershipPruneSkipsOwnersTeam(t *testing.T) {
	var deletes []string

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodDelete:
			deletes = append(deletes, r.URL.Path)

			return response(http.StatusNoContent, ""), nil

		case strings.HasSuffix(r.URL.Path, "/teams") &&
			r.URL.Query().Get("page") == "1":
			return response(
				http.StatusOK,
				`[{"id":1,"name":"Owners"},{"id":2,"name":"ci"},`+
					`{"id":3,"name":"old"}]`,
			), nil

		case strings.HasSuffix(r.URL.Path, "/teams"):
			return response(http.StatusOK, `[]`), nil

		default: // the user is a member of every team
			return response(http.StatusNoContent, ""), nil
		}
	})
	api, _ := forgeapi.New("https://forgejo.invalid", "admin",
		forgeapi.WithHTTPClient(&http.Client{Transport: transport}),
		forgeapi.WithRetries(0))
	membership := &forgev1.ForgejoMembership{
		Spec: forgev1.MembershipSpec{
			CommonSpec:   forgev1.CommonSpec{Prune: true},
			Organization: "acme", Username: "jake",
			Teams: []string{"ci"},
		},
	}

	err := pruneMembershipTeams(context.Background(), api, membership)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"/api/v1/teams/3/members/jake"}
	if !slices.Equal(deletes, want) {
		t.Fatalf("deletes=%v, want %v", deletes, want)
	}
}
