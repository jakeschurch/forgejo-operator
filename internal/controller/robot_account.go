package controller

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
)

// passwordAppliedAnnotation records, on the password Secret, a hash of the
// password last pushed to Forgejo. A regenerated Secret is written without it
// (credentials.StableSecret builds fresh annotations), so a nonce bump or a
// deleted Secret always reaches Forgejo, and an applied one costs no request.
const passwordAppliedAnnotation = "forgejo.jakeschurch.com/password-applied"

func (r *managedReconciler) reconcileRobotAccount(
	ctx context.Context,
	api *forgeapi.Client,
	v *forgev1.ForgejoRobotAccount,
) (string, error) {
	name := v.Spec.PasswordSecretName
	if name == "" {
		name = v.Name + "-password"
	}

	secret, err := r.generatedSecret(
		ctx,
		v,
		name,
		"password",
		v.Spec.RotationNonce,
	)
	if err != nil {
		return "", err
	}

	password := string(secret.Data["password"])

	var remote struct {
		ID      int64 `json:"id"`
		IsAdmin bool  `json:"is_admin"`
	}

	err = api.Do(
		ctx,
		http.MethodGet,
		"users/"+esc(v.Spec.Username),
		nil,
		&remote,
	)
	switch {
	case isNotFound(err):
		err = api.Do(
			ctx,
			http.MethodPost,
			"admin/users",
			map[string]any{
				"username":             v.Spec.Username,
				"email":                v.Spec.Email,
				"password":             password,
				"must_change_password": false,
				"admin":                false,
			},
			&remote,
		)

	case err != nil, remote.IsAdmin:
		// Never reset a site administrator's password.
		return strconv.FormatInt(remote.ID, 10), err

	case secret.Annotations[passwordAppliedAnnotation] == pushMirrorCredentialHash(v.Spec.Username, password):
		return strconv.FormatInt(remote.ID, 10), nil

	default:
		// Only these fields: sending login_name would rewrite it.
		err = api.Do(
			ctx,
			http.MethodPatch,
			"admin/users/"+esc(v.Spec.Username),
			map[string]any{"password": password, "must_change_password": false},
			nil,
		)
	}

	if err != nil {
		return "", err
	}

	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}

	secret.Annotations[passwordAppliedAnnotation] = pushMirrorCredentialHash(
		v.Spec.Username,
		password,
	)
	if err := r.Update(ctx, secret); err != nil {
		return "", fmt.Errorf("record applied robot password: %w", err)
	}

	return strconv.FormatInt(remote.ID, 10), nil
}
