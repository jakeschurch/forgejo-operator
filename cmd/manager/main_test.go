package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

type fakeCacheSyncer func(context.Context) bool

func (f fakeCacheSyncer) WaitForCacheSync(
	ctx context.Context,
) bool {
	return f(ctx)
}

func TestCacheReady(t *testing.T) {
	for _, name := range []string{"synced", "unsynced", "shutdown", "shutdown-during-sync", "request-canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
			called := false
			cache := fakeCacheSyncer(func(probeCtx context.Context) bool {
				called = true
				switch name {
				case "unsynced", "request-canceled":
					<-probeCtx.Done()
					return false
				case "shutdown-during-sync":
					cancel()
				}
				return true
			})
			if name == "shutdown" {
				cancel()
			}
			if name == "request-canceled" {
				requestCtx, cancelRequest := context.WithCancel(
					request.Context(),
				)
				cancelRequest()
				request = request.WithContext(requestCtx)
			}
			start := time.Now()
			err := cacheReady(ctx, cache)(request)
			if name == "synced" && err != nil {
				t.Fatalf("synced cache: %v", err)
			}
			if name != "synced" && err == nil {
				t.Fatal("readiness unexpectedly passed")
			}
			if name == "shutdown" {
				if called {
					t.Fatal("shutdown must fail without waiting on cache")
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("shutdown = %v; want context.Canceled", err)
				}
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Fatalf("readiness exceeded kubelet timeout: %s", elapsed)
			}
		})
	}
}

func TestRunReturnsKubeconfigErrorInsteadOfExiting_K19(t *testing.T) {
	t.Setenv("KUBECONFIG", "/nonexistent/kubeconfig")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("HOME", t.TempDir())

	err := run(managerConfig{metricsAddress: "0", probeAddress: "0"}, "")
	if err == nil || !strings.Contains(err.Error(), "load kubeconfig") {
		t.Fatalf("run = %v; want a wrapped kubeconfig error to log", err)
	}
}

type effectiveConfigLine struct {
	GPGController      string `json:"gpgController"`
	MetricsSecure      bool   `json:"metricsSecure"`
	LeaderElection     bool   `json:"leaderElection"`
	MetricsBindAddress string `json:"metricsBindAddress"`
}

func TestLogEffectiveConfig_K19(t *testing.T) {
	for namespace, want := range map[string]string{"": "disabled: POD_NAMESPACE is empty", "ns": "enabled"} {
		var out bytes.Buffer

		logger := zap.New(zap.WriteTo(&out))
		logEffectiveConfig(
			logger,
			managerConfig{
				metricsAddress:      ":8443",
				shouldSecureMetrics: true,
				shouldLeaderElect:   true,
			},
			namespace,
		)

		var line effectiveConfigLine

		if err := json.Unmarshal(out.Bytes(), &line); err != nil {
			t.Fatalf("log output %q is not a JSON line: %v", out.String(), err)
		}

		if wantLine := (effectiveConfigLine{want, true, true, ":8443"}); line != wantLine {
			t.Fatalf("effective configuration = %+v; want %+v", line, wantLine)
		}
	}
}
