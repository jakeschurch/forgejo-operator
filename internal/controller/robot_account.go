package controller

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	forgeapi "github.com/jakeschurch/forgejo-operator/internal/forgejo"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// passwordAppliedAnnotation records, on the password Secret, a hash of the
// password last pushed to Forgejo. A regenerated Secret is written without it
// (credentials.StableSecret builds fresh annotations), so a nonce bump or a
// deleted Secret always reaches Forgejo, and an applied one costs no request.
const passwordAppliedAnnotation = "forgejo.jakeschurch.com/password-applied"

// managePasswordAnnotation, "true" on a ForgejoRobotAccount, lets the operator
// push the Secret password to a user it did not create (status.createdUser
// false): robots made before provenance was recorded opt in to rotation sync.
const managePasswordAnnotation = "forgejo.jakeschurch.com/manage-password"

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
	case err == nil && remote.IsAdmin:
		return "", &adoptionRefusedError{username: v.Spec.Username}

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
		v.Status.CreatedUser = err == nil

	case err != nil:
		return "", err

	case secret.Annotations[passwordAppliedAnnotation] == pushMirrorCredentialHash(v.Spec.Username, password):
		return strconv.FormatInt(remote.ID, 10), nil

	// An adopted user is read-only: resetting its password would hand the
	// CR author someone else's account.
	case !v.Status.CreatedUser && v.Annotations[managePasswordAnnotation] != "true":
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

// adoptionRefusedError keeps a robot CR off a site administrator: adopting one
// would let the operator reset an administrator's password.
type adoptionRefusedError struct{ username string }

func (e *adoptionRefusedError) Error() string {
	return fmt.Sprintf(
		"user %q is a site administrator; a robot account never adopts one",
		e.username,
	)
}

func (e *adoptionRefusedError) ConditionReason() string {
	return "AdoptionRefused"
}

// keepsRobotUser reports whether deleting this robot CR must leave its Forgejo
// user alone: only a user the operator created is deleted. Robots created
// before this was recorded have no provenance and are orphaned, never deleted.
func keepsRobotUser(ctx context.Context, object client.Object) bool {
	robot, ok := object.(*forgev1.ForgejoRobotAccount)
	if !ok || robot.Status.CreatedUser {
		return false
	}

	log.FromContext(ctx).Info(
		"orphaning Forgejo user: the operator did not create it",
		"username", robot.Spec.Username,
	)

	return true
}
