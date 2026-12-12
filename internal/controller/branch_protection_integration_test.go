package controller

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestIntegrationBranchProtectionEnforcesChecksAndAllowsQueuePush(t *testing.T) {
	f := startForgejo(t)
	harness := newOperatorHarness(t, f)
	api := f.client(t, f.providerToken)
	ctx := context.Background()
	const name = "required-checks"
	path := "repos/" + integrationAdmin + "/" + name
	if err := api.Do(ctx, http.MethodPost, "user/repos", map[string]any{"name": name, "auto_init": true, "default_branch": "main"}, nil); err != nil {
		t.Fatal(err)
	}
	object := &forgev1.ForgejoBranchProtection{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: integrationNamespace},
		Spec:       forgev1.BranchProtectionSpec{CommonSpec: forgev1.CommonSpec{ProviderRef: "default"}, Owner: integrationAdmin, Repository: name, Branch: "main", RequiredStatusContexts: []string{"margo/required-checks"}, EnablePush: true, EnableMerge: true},
	}
	reconciler := &managedReconciler{Reconciler: Reconciler{Client: harness.kube}}
	reconcile := func(want bool) {
		t.Helper()
		if _, err := reconciler.reconcile(ctx, api, object); err != nil {
			t.Fatal(err)
		}
		var protection struct {
			EnableStatusCheck bool     `json:"enable_status_check"`
			Contexts          []string `json:"status_check_contexts"`
		}
		if err := api.Do(ctx, http.MethodGet, path+"/branch_protections/main", nil, &protection); err != nil {
			t.Fatal(err)
		}
		if protection.EnableStatusCheck != want || len(protection.Contexts) != len(object.Spec.RequiredStatusContexts) {
			t.Fatalf("required checks not reconciled: %+v", protection)
		}
	}
	reconcile(true)
	parent := t.TempDir()
	directory := filepath.Join(parent, "checkout")
	git := func(workdir string, arguments ...string) string {
		t.Helper()
		command := exec.Command("git", append([]string{"-C", workdir}, arguments...)...)
		basic := base64.StdEncoding.EncodeToString([]byte(integrationAdmin + ":" + integrationPassword))
		command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_COUNT=3", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+basic, "GIT_CONFIG_KEY_1=user.name", "GIT_CONFIG_VALUE_1=Integration", "GIT_CONFIG_KEY_2=user.email", "GIT_CONFIG_VALUE_2=integration@example.invalid")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(arguments, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}
	git(parent, "clone", "--quiet", f.url+"/"+integrationAdmin+"/"+name+".git", directory)
	git(directory, "checkout", "-b", "candidate")
	if err := os.WriteFile(filepath.Join(directory, "candidate.txt"), []byte("candidate\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git(directory, "add", "candidate.txt")
	git(directory, "commit", "-m", "candidate")
	revision := git(directory, "rev-parse", "HEAD")
	git(directory, "push", "origin", "candidate")
	var pull struct {
		Number int `json:"number"`
	}
	if err := api.Do(ctx, http.MethodPost, path+"/pulls", map[string]any{"title": "candidate", "head": "candidate", "base": "main"}, &pull); err != nil {
		t.Fatal(err)
	}
	mergePath := path + "/pulls/1/merge"
	if pull.Number != 1 {
		t.Fatalf("unexpected pull number %d", pull.Number)
	}
	err := api.Do(ctx, http.MethodPost, mergePath, map[string]any{"Do": "merge", "head_commit_id": revision, "force_merge": false}, nil)
	if err == nil {
		t.Fatal("unchecked pull request merged")
	}
	if status := apiStatus(t, err); status != http.StatusMethodNotAllowed {
		t.Fatalf("unchecked merge returned HTTP %d", status)
	}
	t.Logf("unchecked native merge blocked: %v", err)
	if err := api.Do(ctx, http.MethodPost, path+"/statuses/"+revision, map[string]any{"context": "margo/required-checks", "state": "success"}, nil); err != nil {
		t.Fatal(err)
	}
	err = api.Do(ctx, http.MethodPost, mergePath, map[string]any{"Do": "merge", "head_commit_id": revision, "force_merge": false}, nil)
	if err == nil {
		t.Fatal("native merge bypassed the queue-only merge whitelist")
	}
	if status := apiStatus(t, err); status != http.StatusMethodNotAllowed {
		t.Fatalf("queue-only merge returned HTTP %d", status)
	}
	git(directory, "checkout", "main")
	git(directory, "merge", "--no-ff", "-m", "queue landing", "candidate")
	landed := git(directory, "rev-parse", "HEAD")
	git(directory, "push", "origin", "main")
	if remote := git(directory, "ls-remote", "origin", "refs/heads/main"); !strings.HasPrefix(remote, landed+"\t") {
		t.Fatalf("queue push did not land: %s", remote)
	}
	object.Spec.RequiredStatusContexts = nil
	reconcile(false)
}

// A push allowlist must hold against real Forgejo: the allowlisted bot pushes
// the protected branch directly, and any other writer (here the site admin) is
// refused and has to land through a pull request.
func TestIntegrationBranchProtectionPushAllowlist(t *testing.T) {
	f := startForgejo(t)
	harness := newOperatorHarness(t, f)
	api := f.client(t, f.providerToken)
	ctx := context.Background()
	const name, bot = "push-allowlist", "allowed-bot"
	path := "repos/" + integrationAdmin + "/" + name
	if err := api.Do(ctx, http.MethodPost, "user/repos", map[string]any{"name": name, "auto_init": true, "default_branch": "main"}, nil); err != nil {
		t.Fatal(err)
	}
	f.createUser(t, bot)
	if err := api.Do(ctx, http.MethodPut, path+"/collaborators/"+bot, map[string]any{"permission": "write"}, nil); err != nil {
		t.Fatal(err)
	}
	object := &forgev1.ForgejoBranchProtection{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: integrationNamespace},
		Spec:       forgev1.BranchProtectionSpec{CommonSpec: forgev1.CommonSpec{ProviderRef: "default"}, Owner: integrationAdmin, Repository: name, Branch: "main", EnablePush: true, PushAllowlistUsers: []string{bot}},
	}
	reconciler := &managedReconciler{Reconciler: Reconciler{Client: harness.kube}}
	if _, err := reconciler.reconcile(ctx, api, object); err != nil {
		t.Fatal(err)
	}
	var protection struct {
		Patterns            string   `json:"unprotected_file_patterns"`
		Mergers             []string `json:"merge_whitelist_usernames"`
		EnablePushWhitelist bool     `json:"enable_push_whitelist"`
		Usernames           []string `json:"push_whitelist_usernames"`
	}
	if err := api.Do(ctx, http.MethodGet, path+"/branch_protections/main", nil, &protection); err != nil {
		t.Fatal(err)
	}
	if !protection.EnablePushWhitelist || len(protection.Usernames) != 1 || protection.Usernames[0] != bot {
		t.Fatalf("push allowlist not reconciled: %+v", protection)
	}
	push := func(user, file, branch string) error {
		t.Helper()
		directory := filepath.Join(t.TempDir(), user)
		run := func(arguments ...string) ([]byte, error) {
			command := exec.Command("git", arguments...)
			basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + integrationPassword))
			command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_COUNT=3", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic "+basic, "GIT_CONFIG_KEY_1=user.name", "GIT_CONFIG_VALUE_1="+user, "GIT_CONFIG_KEY_2=user.email", "GIT_CONFIG_VALUE_2="+user+"@example.invalid")
			return command.CombinedOutput()
		}
		for _, step := range [][]string{
			{"clone", "--quiet", f.url + "/" + integrationAdmin + "/" + name + ".git", directory},
		} {
			if out, err := run(step...); err != nil {
				t.Fatalf("git %v: %v: %s", step, err, out)
			}
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(directory, file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, file), []byte(file+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, step := range [][]string{{"-C", directory, "add", file}, {"-C", directory, "commit", "-qm", file}} {
			if out, err := run(step...); err != nil {
				t.Fatalf("git %v: %v: %s", step, err, out)
			}
		}
		out, err := run("-C", directory, "push", "origin", "HEAD:"+branch)
		t.Logf("%s push: %s", user, out)
		return err
	}
	if err := push(integrationAdmin, "admin.txt", "main"); err == nil {
		t.Fatal("a writer outside the push allowlist pushed the protected branch")
	}
	if err := push(bot, "bot.txt", "main"); err != nil {
		t.Fatalf("allowlisted bot could not push: %v", err)
	}
	const values = "clusters/prod/values.yaml"
	object.Spec.EnablePush = false
	object.Spec.PushAllowlistUsers = []string{}
	object.Spec.UnprotectedFilePatterns = ptr(values)
	object.Spec.EnableMerge = true
	object.Spec.MergeAllowlistUsers = []string{integrationAdmin}
	object.Spec.RequiredApprovals = 1
	if _, err := reconciler.reconcile(ctx, api, object); err != nil {
		t.Fatal(err)
	}
	object.Spec.UnprotectedFilePatterns = nil
	object.Spec.MergeAllowlistUsers = nil
	if _, err := reconciler.reconcile(ctx, api, object); err != nil {
		t.Fatal(err)
	}
	if err := api.Do(ctx, http.MethodGet, path+"/branch_protections/main", nil, &protection); err != nil {
		t.Fatal(err)
	}
	if protection.Patterns != values || len(protection.Mergers) != 1 || protection.Mergers[0] != integrationAdmin {
		t.Fatalf("omitted fields cleared managed values: %+v", protection)
	}
	if err := push(bot, values, "main"); err != nil {
		t.Fatalf("allowed values push failed: %v", err)
	}
	const catalog = "margo/grants/test.yaml"
	for _, file := range []string{catalog, values + ".backup"} {
		if err := push(bot, file, "main"); err == nil {
			t.Fatalf("writer pushed protected path %s", file)
		}
	}
	if err := push(bot, catalog, "candidate"); err != nil {
		t.Fatal(err)
	}
	anonymous := f.client(t, "")
	if err := anonymous.DoBasic(ctx, http.MethodPost, path+"/pulls", bot, integrationPassword, map[string]any{"title": "catalog change", "head": "candidate", "base": "main"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := api.Do(ctx, http.MethodPost, path+"/pulls/1/reviews", map[string]any{"event": "APPROVED", "body": "approved"}, nil); err != nil {
		t.Fatal(err)
	}
	merge := map[string]any{"Do": "merge", "force_merge": false}
	if err := anonymous.DoBasic(ctx, http.MethodPost, path+"/pulls/1/merge", bot, integrationPassword, merge, nil); err == nil || apiStatus(t, err) != http.StatusMethodNotAllowed {
		t.Fatalf("expected writer merge denial, got %v", err)
	}
	if err := api.Do(ctx, http.MethodPost, path+"/pulls/1/merge", merge, nil); err != nil {
		t.Fatalf("reviewed merge failed: %v", err)
	}
}

// Forgejo's PATCH keeps omitted fields: an explicit empty allowlist must send
// it disabled, or the old allowlist stays in force; an undeclared one (field
// absent) must leave it alone. Runs through Reconcile, so the explicit [] also
// survives the operator's finalizer Update.
func TestIntegrationBranchProtectionClearedPushAllowlist_K31(t *testing.T) {
	f := startForgejo(t)
	harness := newOperatorHarness(t, f)
	api := f.client(t, f.providerToken)
	ctx := context.Background()

	const name, bot = "cleared-allowlist", "cleared-bot"

	path := "repos/" + integrationAdmin + "/" + name

	err := api.Do(ctx, http.MethodPost, "user/repos", map[string]any{
		"name": name, "auto_init": true, "default_branch": "main",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	f.createUser(t, bot)

	err = api.Do(ctx, http.MethodPut, path+"/collaborators/"+bot,
		map[string]any{"permission": "write"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	object := &forgev1.ForgejoBranchProtection{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: integrationNamespace,
		},
		Spec: forgev1.BranchProtectionSpec{
			CommonSpec: forgev1.CommonSpec{
				ProviderRef:    "default",
				DeletionPolicy: forgev1.DeletionPolicyDelete,
			},
			Owner: integrationAdmin, Repository: name, Branch: "main",
			EnablePush: true, PushAllowlistUsers: []string{bot},
		},
	}
	if err := harness.kube.Create(ctx, object); err != nil {
		t.Fatal(err)
	}

	reconciler := &managedReconciler{
		Reconciler: Reconciler{Client: harness.kube},
		newObject: func() client.Object {
			return &forgev1.ForgejoBranchProtection{}
		},
	}

	var protection struct {
		EnablePushWhitelist bool     `json:"enable_push_whitelist"`
		Usernames           []string `json:"push_whitelist_usernames"`
	}

	// {bot} declares it; nil (absent) keeps it; [] clears it.
	steps := []struct {
		users  []string
		remote int
	}{{[]string{bot}, 1}, {nil, 1}, {[]string{}, 0}}
	for _, step := range steps {
		err := harness.kube.Get(ctx, client.ObjectKeyFromObject(object), object)
		if err != nil {
			t.Fatal(err)
		}

		object.Spec.PushAllowlistUsers = step.users
		if err := harness.kube.Update(ctx, object); err != nil {
			t.Fatal(err)
		}

		_, err = reconciler.Reconcile(ctx, ctrl.Request{
			NamespacedName: client.ObjectKeyFromObject(object),
		})
		if err != nil {
			t.Fatal(err)
		}

		err = api.Do(ctx, http.MethodGet, path+"/branch_protections/main",
			nil, &protection)
		if err != nil {
			t.Fatal(err)
		}

		if protection.EnablePushWhitelist != (step.remote > 0) ||
			len(protection.Usernames) != step.remote {
			t.Fatalf("declared %#v, Forgejo has %+v", step.users, protection)
		}
	}
}
