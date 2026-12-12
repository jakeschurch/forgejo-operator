package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const eventsHook = `[{"id":52,"config":{"url":"https://events.invalid"}}]`

func webhookFixture(
	transport http.RoundTripper,
	id string,
) (*managedReconciler, *forgev1.ForgejoWebhook) {
	hook := &forgev1.ForgejoWebhook{
		ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "forgejo"},
		Spec: forgev1.WebhookSpec{
			CommonSpec: forgev1.CommonSpec{
				ProviderRef:    "code",
				DeletionPolicy: forgev1.DeletionPolicyOrphan,
			},
			Owner:      "org",
			Repository: "repo",
			URL:        "https://events.invalid",
		},
		Status: forgev1.CommonStatus{RemoteID: id},
	}

	objects := append(
		lifecycleProvider("forgejo", "https://forgejo.invalid"),
		hook,
	)

	return &managedReconciler{
		Reconciler: Reconciler{
			Client:    lifecycleKube(objects...),
			Transport: transport,
		},
		newObject: func() client.Object { return &forgev1.ForgejoWebhook{} },
	}, hook
}

func reconcileHook(
	t *testing.T,
	r *managedReconciler,
	hook *forgev1.ForgejoWebhook,
) {
	t.Helper()

	ctx := context.Background()
	if _, err := r.Reconcile(ctx, lifecycleRequest); err != nil {
		t.Fatal(err)
	}

	if err := r.Get(ctx, lifecycleRequest.NamespacedName, hook); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookPolicyTransition(t *testing.T) {
	for _, policy := range []forgev1.DeletionPolicy{forgev1.DeletionPolicyDelete, forgev1.DeletionPolicyOrphan} {
		t.Run(string(policy), func(t *testing.T) {
			ctx := context.Background()

			var (
				active  []bool
				deletes int
			)

			transport := roundTripFunc(
				func(req *http.Request) (*http.Response, error) {
					const base = "/api/v1/repos/org/repo/hooks"

					switch req.Method + " " + req.URL.Path {
					case "GET " + base:
						switch req.URL.Query().Get("page") {
						case "1":
							return response(
								http.StatusOK,
								`[{"id":9,"config":{"url":"https://other.invalid"}}]`,
							), nil

						case "2":
							return response(http.StatusOK, eventsHook), nil

						default:
							return response(http.StatusOK, "[]"), nil
						}

					case "PATCH " + base + "/52":
						var body struct {
							Active *bool `json:"active"`
						}

						err := json.NewDecoder(req.Body).Decode(&body)
						if err != nil || body.Active == nil {
							t.Fatalf("missing active: %v", err)
						}

						active = append(active, *body.Active)

					case "DELETE " + base + "/52":
						deletes++

					default:
						t.Fatalf("unexpected %s %s", req.Method, req.URL.Path)
					}

					return response(http.StatusNoContent, ""), nil
				},
			)
			r, hook := webhookFixture(transport, "")
			reconcileHook(t, r, hook)

			if hook.Status.RemoteID != "52" ||
				contains(hook.Finalizers, finalizer) {
				t.Fatalf("unexpected Orphan state: %+v", hook.Status)
			}

			enabled := false
			hook.Spec.Active = &enabled

			hook.Spec.DeletionPolicy = forgev1.DeletionPolicyDelete
			if err := r.Update(ctx, hook); err != nil {
				t.Fatal(err)
			}

			reconcileHook(t, r, hook)

			wasDisabled := len(active) == 2 && active[0] && !active[1]
			if !wasDisabled ||
				!contains(hook.Finalizers, finalizer) {
				t.Fatalf("active=%v finalizers=%v", active, hook.Finalizers)
			}

			wantDeletes := 1

			if policy == forgev1.DeletionPolicyOrphan {
				hook.Spec.DeletionPolicy = policy

				hook.Spec.Active = nil
				if err := r.Update(ctx, hook); err != nil {
					t.Fatal(err)
				}

				reconcileHook(t, r, hook)

				if len(active) != 3 || !active[2] {
					t.Fatalf("rollback active=%v", active)
				}

				wantDeletes = 0
			}

			if err := r.Delete(ctx, hook); err != nil {
				t.Fatal(err)
			}

			if _, err := r.Reconcile(ctx, lifecycleRequest); err != nil {
				t.Fatal(err)
			}

			err := r.Get(ctx, lifecycleRequest.NamespacedName, hook)
			if !apierrors.IsNotFound(err) ||
				deletes != wantDeletes {
				t.Fatalf("get=%v deletes=%d", err, deletes)
			}
		})
	}
}

func TestWebhookIdentityConflict(t *testing.T) {
	for name, pages := range map[string][]string{
		"reused ID":   {`[{"id":52,"config":{"url":"https://other.invalid"}}]`},
		"replacement": {`[{"id":53,"config":{"url":"https://events.invalid"}}]`},
		"duplicate":   {eventsHook, `[{"id":53,"config":{"url":"https://events.invalid"}}]`},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			transport := roundTripFunc(
				func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodGet {
						t.Fatalf("unexpected %s", req.Method)
					}

					if req.URL.Query().Get("page") == "1" {
						return response(http.StatusOK, pages[0]), nil
					}

					if len(pages) > 1 {
						return response(http.StatusOK, pages[1]), nil
					}

					return response(http.StatusOK, "[]"), nil
				},
			)
			r, hook := webhookFixture(transport, "52")

			hook.Spec.DeletionPolicy = forgev1.DeletionPolicyDelete
			if err := r.Update(ctx, hook); err != nil {
				t.Fatal(err)
			}

			reconcileHook(t, r, hook)

			if hook.Status.RemoteID != "52" ||
				conditionOf(
					hook.Status.Conditions,
				).Status != metav1.ConditionFalse {
				t.Fatalf("lost claim or accepted conflict: %+v", hook.Status)
			}

			if err := r.Delete(ctx, hook); err != nil {
				t.Fatal(err)
			}

			result, err := r.Reconcile(ctx, lifecycleRequest)
			if err != nil {
				t.Fatal(err)
			}

			if err := r.Get(
				ctx,
				lifecycleRequest.NamespacedName,
				hook,
			); err != nil {
				t.Fatal(err)
			}

			requireReportedRetry(
				t,
				hook.Finalizers,
				hook.Status.Conditions,
				result.RequeueAfter > 0,
			)
		})
	}
}

func TestWebhookFailedAdoptionHasNoDeleteClaim(t *testing.T) {
	transport, _ := recordingForgejo(func(method, path string) (int, string) {
		switch method {
		case http.MethodGet:
			return http.StatusOK, eventsHook

		case http.MethodPatch:
			return http.StatusForbidden, ""

		default:
			t.Fatalf("unexpected %s %s", method, path)
		}

		return http.StatusBadRequest, ""
	})
	r, hook := webhookFixture(transport, "")
	reconcileHook(t, r, hook)

	if hook.Status.RemoteID != "" ||
		conditionOf(hook.Status.Conditions).Status != metav1.ConditionFalse {
		t.Fatalf("failed adoption recorded: %+v", hook.Status)
	}
}

func TestWebhookAbsentOnCreateAndFinalize(t *testing.T) {
	ctx := context.Background()
	creates := 0

	transport, _ := recordingForgejo(func(method, path string) (int, string) {
		switch method {
		case http.MethodGet:
			return http.StatusOK, "[]"

		case http.MethodPost:
			creates++

			return http.StatusCreated, `{"id":53}`

		default:
			t.Fatalf("unexpected %s %s", method, path)
		}

		return http.StatusBadRequest, ""
	})
	r, hook := webhookFixture(transport, "")
	hook.Spec.DeletionPolicy = forgev1.DeletionPolicyDelete

	if err := r.Update(ctx, hook); err != nil {
		t.Fatal(err)
	}

	reconcileHook(t, r, hook)

	if hook.Status.RemoteID != "53" {
		t.Fatalf("created ID = %q", hook.Status.RemoteID)
	}

	if err := r.Delete(ctx, hook); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Reconcile(ctx, lifecycleRequest); err != nil {
		t.Fatal(err)
	}

	err := r.Get(ctx, lifecycleRequest.NamespacedName, hook)
	if !apierrors.IsNotFound(err) || creates != 1 {
		t.Fatalf("get=%v creates=%d", err, creates)
	}
}

func TestWebhookRepeatedFullPageStopsAdoption(t *testing.T) {
	reads := 0
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet {
			t.Fatalf("unexpected %s with incomplete listing", req.Method)
		}

		reads++

		limit, err := strconv.Atoi(req.URL.Query().Get("limit"))
		if err != nil || limit < 1 {
			t.Fatalf("invalid page limit %d: %v", limit, err)
		}

		hooks := make([]remoteWebhook, limit)
		for i := range hooks {
			hooks[i].ID = int64(i + 1)
		}

		hooks[0].Config = map[string]string{"url": "https://events.invalid"}

		data, err := json.Marshal(hooks)
		if err != nil {
			t.Fatal(err)
		}

		return response(http.StatusOK, string(data)), nil
	})
	r, hook := webhookFixture(transport, "")
	reconcileHook(t, r, hook)

	ready := conditionOf(hook.Status.Conditions)
	if reads != 2 || ready.Status != metav1.ConditionFalse {
		t.Fatalf("reads=%d ready=%+v", reads, ready)
	}
}
