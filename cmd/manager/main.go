package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/go-logr/logr"
	forgev1 "github.com/jakeschurch/forgejo-operator/api/v1alpha1"
	"github.com/jakeschurch/forgejo-operator/internal/controller"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// managerConfig is the effective command-line configuration.
type managerConfig struct {
	metricsAddress, probeAddress           string
	shouldLeaderElect, shouldSecureMetrics bool
}

const defaultOn = true

var setupLog = ctrl.Log.WithName("setup")

func main() {
	var cfg managerConfig

	zapOptions := zap.Options{}
	zapOptions.BindFlags(flag.CommandLine)
	flag.StringVar(
		&cfg.metricsAddress,
		"metrics-bind-address",
		":8443",
		"metrics endpoint address",
	)
	flag.StringVar(
		&cfg.probeAddress,
		"health-probe-bind-address",
		":8081",
		"probe endpoint address",
	)
	flag.BoolVar(
		&cfg.shouldLeaderElect,
		"leader-elect",
		defaultOn,
		"enable leader election",
	)
	flag.BoolVar(
		&cfg.shouldSecureMetrics,
		"metrics-secure",
		defaultOn,
		"serve metrics with authentication and authorization",
	)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOptions)))

	if err := run(cfg, os.Getenv("POD_NAMESPACE")); err != nil {
		setupLog.Error(err, "manager failed")
		os.Exit(1)
	}
}

// logEffectiveConfig records once at startup what the manager will run with.
func logEffectiveConfig(
	logger logr.Logger,
	cfg managerConfig,
	podNamespace string,
) {
	gpg := "enabled"
	if podNamespace == "" {
		gpg = "disabled: POD_NAMESPACE is empty"
	}

	logger.Info("effective configuration",
		"leaderElection", cfg.shouldLeaderElect,
		"metricsBindAddress", cfg.metricsAddress,
		"metricsSecure", cfg.shouldSecureMetrics,
		"healthProbeBindAddress", cfg.probeAddress,
		"gpgController", gpg)
}

func run(cfg managerConfig, podNamespace string) error {
	logEffectiveConfig(setupLog, cfg, podNamespace)

	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(forgev1.AddToScheme(scheme))

	metrics := server.Options{
		BindAddress:   cfg.metricsAddress,
		SecureServing: cfg.shouldSecureMetrics,
		TLSOpts: []func(*tls.Config){
			func(c *tls.Config) { c.MinVersion = tls.VersionTLS12 },
		},
	}
	if cfg.shouldSecureMetrics {
		metrics.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	restConfig, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load kubeconfig: %w", err)
	}

	watches := os.Getenv("GPG_SECRET_WATCHES")
	var managerClient client.Options
	if watches != "" {
		// A cached Get would implicitly start an unrestricted Secret informer.
		managerClient.Cache = &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}}}
	}

	manager, err := ctrl.NewManager(
		restConfig,
		leaderElectionOptions(ctrl.Options{
			Scheme:                 scheme,
			Client:                 managerClient,
			Metrics:                metrics,
			HealthProbeBindAddress: cfg.probeAddress,
			LeaderElection:         cfg.shouldLeaderElect,
			LeaderElectionID:       "forgejo-operator.forgejo.jakeschurch.com",
			// 2026-11-11: warm standby sources before readiness can allow retirement
			// of the old leader; release the lease after manager shutdown completes.
			Controller: config.Controller{
				EnableWarmup: ptr.To(true),
			},
			LeaderElectionReleaseOnCancel: true,
		}),
	)
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	base := controller.Reconciler{Client: manager.GetClient()}
	setups := []func(ctrl.Manager) error{
		(&controller.ProviderReconciler{Reconciler: base}).SetupWithManager,
		(&controller.OrganizationReconciler{Reconciler: base}).SetupWithManager,
		(&controller.RepositoryReconciler{Reconciler: base}).SetupWithManager,
		(&controller.SSHKeyReconciler{Reconciler: base}).SetupWithManager,
	}
	if podNamespace != "" {
		setups = append(
			setups,
			(&controller.GPGKeyReconciler{Reconciler: base, StateNamespace: podNamespace, SecretWatches: watches}).SetupWithManager,
		)
	}
	setups = append(setups, controller.ManagedSetups(base)...)
	for _, setup := range setups {
		if err := setup(manager); err != nil {
			return fmt.Errorf("set up controller: %w", err)
		}
	}
	// 2026-11-11: readiness includes cache initialization and shutdown, including
	// healthy election standbys; liveness must survive remote dependency outages.
	ctx := ctrl.SetupSignalHandler()
	ready := cacheReady(ctx, manager.GetCache())
	if err := manager.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("add healthz check: %w", err)
	}

	if err := manager.AddReadyzCheck("readyz", ready); err != nil {
		return fmt.Errorf("add readyz check: %w", err)
	}
	if err := manager.Start(ctx); err != nil {
		return fmt.Errorf("run manager: %w", err)
	}

	return nil
}

// cacheSyncer lets readiness be checked without running a Kubernetes manager.
type cacheSyncer interface {
	WaitForCacheSync(context.Context) bool
}

func cacheReady(ctx context.Context, cache cacheSyncer) healthz.Checker {
	return func(request *http.Request) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Leave time for the error response within the kubelet's 1s timeout.
		probeCtx, cancel := context.WithTimeout(
			request.Context(),
			500*time.Millisecond,
		)
		defer cancel()
		if !cache.WaitForCacheSync(probeCtx) {
			return fmt.Errorf("cache not synchronized")
		}
		return ctx.Err()
	}
}

// 2026-11-13 (margo-0u0.3): the default 2s retry causes 29 Lease PUTs/min
// per operator. Use 10s retries to reduce API writes; crash failover increasing
// from 15s to 60s is accepted.
const (
	leaderElectionLeaseDuration = 60 * time.Second
	leaderElectionRenewDeadline = 40 * time.Second
	leaderElectionRetryPeriod   = 10 * time.Second
)

func leaderElectionOptions(options ctrl.Options) ctrl.Options {
	leaseDuration := leaderElectionLeaseDuration
	renewDeadline := leaderElectionRenewDeadline
	retryPeriod := leaderElectionRetryPeriod
	options.LeaseDuration = &leaseDuration
	options.RenewDeadline = &renewDeadline
	options.RetryPeriod = &retryPeriod
	return options
}
