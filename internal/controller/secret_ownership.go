package controller

import (
	"context"
	"fmt"

	"github.com/jakeschurch/forgejo-operator/internal/credentials"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ownsSecret reports whether the operator generated this Secret. Every
// generated Secret carries the rotation-nonce annotation, often with the empty
// default nonce, so presence of the key is the marker, not its value.
func ownsSecret(secret *corev1.Secret) bool {
	_, ok := secret.Annotations[credentials.RotationNonceAnnotation]

	return ok
}

// secretNotOwnedError refuses to overwrite a Secret the operator did not make.
type secretNotOwnedError struct{ name string }

func (e *secretNotOwnedError) Error() string {
	return fmt.Sprintf(
		"Secret %q exists without the %s annotation; "+
			"refusing to overwrite a Secret this operator did not create",
		e.name, credentials.RotationNonceAnnotation,
	)
}

func (e *secretNotOwnedError) ConditionReason() string {
	return "SecretNotOwned"
}

// deleteOwnedSecret deletes a generated Secret, and silently keeps one that
// lacks the operator's marker: it was never ours to delete.
func (r *managedReconciler) deleteOwnedSecret(
	ctx context.Context,
	namespace, name string,
) error {
	var secret corev1.Secret

	key := types.NamespacedName{Namespace: namespace, Name: name}
	if err := r.Get(ctx, key, &secret); err != nil {
		return client.IgnoreNotFound(err)
	}

	if !ownsSecret(&secret) {
		return nil
	}

	// Preconditions: never delete a Secret replaced since it was checked.
	err := r.Delete(ctx, &secret, client.Preconditions{
		UID: &secret.UID, ResourceVersion: &secret.ResourceVersion,
	})
	if apierrors.IsNotFound(err) {
		return nil
	}

	return err
}
