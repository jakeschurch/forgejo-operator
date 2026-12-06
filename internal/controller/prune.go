package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
)

// maxPrunePages bounds a listing walk so a server that keeps returning full
// pages cannot spin the reconcile forever.
const maxPrunePages = 100

// ownersTeam is the organization's built-in administrators team.
var ownersTeam = []string{"Owners"}

type namedItem struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// listAll walks every page of a Forgejo listing of id/name objects.
func listAll(
	ctx context.Context,
	api *forgeapi.Client,
	path string,
) ([]namedItem, error) {
	var all []namedItem

	lastFirstID := int64(0)

	for page := 1; page <= maxPrunePages; page++ {
		var items []namedItem

		query := "?limit=50&page=" + strconv.Itoa(page)
		if err := api.Do(
			ctx,
			http.MethodGet,
			path+query,
			nil,
			&items,
		); err != nil {
			return nil, err
		}

		// A server that ignores the page parameter repeats the first page.
		if len(items) == 0 || items[0].ID == lastFirstID {
			return all, nil
		}

		lastFirstID = items[0].ID
		all = append(all, items...)
	}

	return nil, errors.New("listing did not end")
}

// declared matches Forgejo names, which are case-insensitive.
func declared(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		return strings.EqualFold(n, name)
	})
}

// pruneTeamRepos removes repositories the spec no longer declares. A team
// with includesAllRepositories has no list of its own to prune.
func pruneTeamRepos(
	ctx context.Context,
	api *forgeapi.Client,
	v *forgev1.ForgejoTeam,
	id int64,
) error {
	if !v.Spec.Prune || v.Spec.IncludesAllRepositories {
		return nil
	}

	base := "teams/" + strconv.FormatInt(id, 10) + "/repos"

	repos, err := listAll(ctx, api, base)
	if err != nil {
		return fmt.Errorf("list team repositories: %w", err)
	}

	for _, repo := range repos {
		if declared(v.Spec.Repositories, repo.Name) {
			continue
		}

		path := base + "/" + esc(v.Spec.Organization) + "/" + esc(repo.Name)

		err := api.Do(ctx, http.MethodDelete, path, nil, nil)
		if err != nil && !isNotFound(err) {
			return fmt.Errorf("prune team repository %s: %w", repo.Name, err)
		}
	}

	return nil
}

// pruneMembershipTeams removes the user from the organization's teams the
// spec does not declare. With no teams declared the CR only asserts an
// existing membership, so there is nothing to prune.
func pruneMembershipTeams(
	ctx context.Context,
	api *forgeapi.Client,
	v *forgev1.ForgejoMembership,
) error {
	if !v.Spec.Prune || len(v.Spec.Teams) == 0 {
		return nil
	}

	teams, err := listAll(ctx, api, "orgs/"+esc(v.Spec.Organization)+"/teams")
	if err != nil {
		return fmt.Errorf("list organization teams: %w", err)
	}

	for _, team := range teams {
		// Owners is never pruned: it would demote an organization owner, and
		// Forgejo refuses to remove the last one.
		isKept := declared(v.Spec.Teams, team.Name) ||
			declared(ownersTeam, team.Name)
		if isKept {
			continue
		}

		path := "teams/" + strconv.FormatInt(team.ID, 10) +
			"/members/" + esc(v.Spec.Username)

		err := api.Do(ctx, http.MethodGet, path, nil, nil)
		if isNotFound(err) {
			continue
		}

		if err == nil {
			err = api.Do(ctx, http.MethodDelete, path, nil, nil)
		}

		if err != nil && !isNotFound(err) {
			return fmt.Errorf("prune team %s: %w", team.Name, err)
		}
	}

	return nil
}
