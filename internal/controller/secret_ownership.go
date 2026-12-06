package controller

import (
	"context"
	"fmt"
	"reflect"

	"github.com/jakeschurch/forgejo-operator/internal/credentials"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// secretOwnerAnnotation names the CR ("<Kind>/<name>", same namespace) a
// generated Secret belongs to.
const secretOwnerAnnotation = "forgejo.jakeschurch.com/owner"

// ownsSecret reports whether the operator generated this Secret for object.
// Every generated Secret carries the rotation-nonce annotation, often with the
// empty default nonce, so presence of the key is the marker, not its value.
// A marked Secret without an owner predates owners and belongs to whichever
// CR writes it next.
func ownsSecret(secret *corev1.Secret, object client.Object) bool {
	_, ok := secret.Annotations[credentials.RotationNonceAnnotation]
	owner, hasOwner := secret.Annotations[secretOwnerAnnotation]

	return ok && (!hasOwner || owner == secretOwner(object))
}

// secretOwner is the secretOwnerAnnotation value for object. The Go type name
// is the Kind: TypeMeta is empty on typed objects read from the client.
func secretOwner(object client.Object) string {
	kind := reflect.Indirect(reflect.ValueOf(object)).Type().Name()

	return kind + "/" + object.GetName()
}

// claimSecret refuses a Secret not generated for object, and stamps a legacy
// one (marker but no owner) with object as its owner.
func (r *managedReconciler) claimSecret(
	ctx context.Context,
	secret *corev1.Secret,
	object client.Object,
) error {
	if !ownsSecret(secret, object) {
		return &secretNotOwnedError{name: secret.Name}
	}

	if _, ok := secret.Annotations[secretOwnerAnnotation]; ok {
		return nil
	}

	secret.Annotations[secretOwnerAnnotation] = secretOwner(object)

	return r.Update(ctx, secret)
}

// secretNotOwnedError refuses to overwrite a Secret the operator did not make.
type secretNotOwnedError struct{ name string }

func (e *secretNotOwnedError) Error() string {
	return fmt.Sprintf(
		"Secret %q exists without the %s annotation, or %s names "+
			"another resource; refusing to overwrite a Secret this "+
			"operator did not create for this resource",
		e.name, credentials.RotationNonceAnnotation, secretOwnerAnnotation,
	)
}

func (e *secretNotOwnedError) ConditionReason() string {
	return "SecretNotOwned"
}

// deleteOwnedSecret deletes object's generated Secret, and silently keeps one
// that lacks the operator's marker or belongs to another CR: it was never
// object's to delete.
func (r *managedReconciler) deleteOwnedSecret(
	ctx context.Context,
	object client.Object,
	name string,
) error {
	var secret corev1.Secret

	key := types.NamespacedName{Namespace: object.GetNamespace(), Name: name}
	if err := r.Get(ctx, key, &secret); err != nil {
		return client.IgnoreNotFound(err)
	}

	if !ownsSecret(&secret, object) {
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
