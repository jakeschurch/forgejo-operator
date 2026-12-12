package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strconv"

	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
)

type remoteWebhook struct {
	ID     int64             `json:"id"`
	Config map[string]string `json:"config"`
}

// findWebhook resolves a unique URL within one repository or organization.
// Once recorded, both the ID and URL must agree before a PATCH or DELETE.
// An empty result means neither identity exists.
func findWebhook(
	ctx context.Context,
	api *forgeapi.Client,
	base, target, recorded string,
) (string, error) {
	if target == "" {
		return "", errors.New("webhook URL is required")
	}

	var (
		match string
		first []remoteWebhook
	)

	const (
		maxPages = 100
		pageSize = 50
	)

	for page := 1; page <= maxPages; page++ {
		var hooks []remoteWebhook

		path := fmt.Sprintf("%s?limit=%d&page=%d", base, pageSize, page)
		if err := api.Do(ctx, http.MethodGet, path, nil, &hooks); err != nil {
			if page > 1 && isNotFound(err) {
				return "", errors.New("incomplete webhook listing")
			}

			return "", err
		}

		// Some endpoints ignore page and return the whole collection.
		isRepeated := page == 2 && reflect.DeepEqual(hooks, first)
		if isRepeated && len(hooks) >= pageSize {
			return "", errors.New("webhook listing repeated a full page")
		}

		if len(hooks) == 0 || isRepeated {
			return match, nil
		}

		if page == 1 {
			first = hooks
		}

		var err error

		match, err = matchWebhook(hooks, target, recorded, match)
		if err != nil {
			return "", err
		}
	}

	return "", errors.New("webhook listing exceeded page limit")
}

func matchWebhook(
	hooks []remoteWebhook,
	target, recorded, match string,
) (string, error) {
	for _, hook := range hooks {
		id := strconv.FormatInt(hook.ID, 10)
		if hook.Config["url"] != target {
			if id == recorded {
				return "", errors.New(
					"recorded webhook ID points to a different URL",
				)
			}

			continue
		}

		changed := recorded != "" && recorded != id
		if hook.ID <= 0 || changed {
			return "", errors.New("webhook URL has an unexpected ID")
		}

		if match != "" {
			return "", errors.New("multiple webhooks match the declared URL")
		}

		match = id
	}

	return match, nil
}
