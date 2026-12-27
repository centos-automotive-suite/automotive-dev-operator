/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package main provides the entry point for the automotive-dev-operator controller manager.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"

	imagev1 "github.com/openshift/api/image/v1"
	routev1 "github.com/openshift/api/route/v1"
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	securityv1 "github.com/openshift/api/security/v1"
	shipwrightv1beta1 "github.com/shipwright-io/build/pkg/apis/build/v1beta1"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/telemetry"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/buildercache"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/catalogimage"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/containerbuild"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/image"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/imagebuild"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/imagereseal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/operatorconfig"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/scheduledimagebuild"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/testrun"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/webhookdelivery"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/workspace"
	// +kubebuilder:scaffold:imports
)

const (
	modeAll      = "all"
	modePlatform = "platform"
	modeBuild    = "build"
)

type catalogPublisherAdapter struct {
	publisher *catalogimage.Publisher
}

func (a *catalogPublisherAdapter) PublishFromImageBuild(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	catalogName string,
	tags []string,
	authSecretRef *automotivev1alpha1.AuthSecretReference,
) (*catalogimage.PublishResult, error) {
	return a.publisher.PublishFromImageBuild(ctx, imageBuild, catalogName, tags, authSecretRef, catalogimage.PublishSourceScheduled)
}

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(automotivev1alpha1.AddToScheme(scheme))
	utilruntime.Must(securityv1.AddToScheme(scheme))
	utilruntime.Must(tektonv1.AddToScheme(scheme))
	utilruntime.Must(routev1.Install(scheme))
	utilruntime.Must(imagev1.Install(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	utilruntime.Must(shipwrightv1beta1.SchemeBuilder.AddToScheme(scheme))

	// +kubebuilder:scaffold:scheme
}

func main() {
	var metricsAddr string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var mode string
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8443", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&mode, "mode", modeAll,
		"Controller mode: 'platform' runs only OperatorConfig controller, "+
			"'build' runs every other controller, "+
			"'all' runs all controllers.")
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if mode != modeAll && mode != modePlatform && mode != modeBuild {
		setupLog.Error(fmt.Errorf("invalid mode %q", mode), "mode must be one of: all, platform, build")
		os.Exit(1)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: tlsOpts,
	})

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.19.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		// TODO(user): TLSOpts is used to allow configuring the TLS config used for the server. If certificates are
		// not provided, self-signed certificates will be generated by default. This option is not recommended for
		// production environments as self-signed certificates do not offer the same level of trust and security
		// as certificates issued by a trusted Certificate Authority (CA). The primary risk is potentially allowing
		// unauthorized access to sensitive metrics data. Consider replacing with CertDir, CertName, and KeyName
		// to provide certificates, ensuring the server communicates using trusted and secure certificates.
		TLSOpts: tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.19.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}
	leaderElectionID := "930f6355.sdv.cloud.redhat.com"
	if mode == modeBuild {
		leaderElectionID = "930f6355-build.sdv.cloud.redhat.com"
	}

	// Support namespace-scoped operation for multi-instance deployment
	watchNamespace := os.Getenv("WATCH_NAMESPACE")
	if watchNamespace != "" {
		setupLog.Info("configuring namespace-scoped operation", "namespace", watchNamespace)
	} else {
		setupLog.Info("configuring cluster-scoped operation")
	}

	setupLog.Info("starting controller", "mode", mode, "leaderElectionID", leaderElectionID)

	mgrOptions := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       leaderElectionID,
	}

	// Set namespace scope if specified
	if watchNamespace != "" {
		mgrOptions.Cache = cache.Options{
			DefaultNamespaces: map[string]cache.Config{
				watchNamespace: {},
			},
		}
	}

	restConfig := ctrl.GetConfigOrDie()
	// controller-runtime v0.21.0 no longer sets client-side rate limits by default.
	// Restore the previous defaults to avoid throttling under the more restrictive
	// client-go defaults (QPS=5, Burst=10).
	restConfig.QPS = 20
	restConfig.Burst = 30

	shutdownTracing := func(context.Context) error { return nil }
	tracingEnabled, tracingEndpoint, tracingSamplingRatio, tracingInsecure := readTracingConfig(restConfig, scheme, watchNamespace)
	if tracingEnabled {
		var err error
		shutdownTracing, err = telemetry.InitTracing(context.Background(), "automotive-dev-operator", tracingEndpoint, tracingSamplingRatio, tracingInsecure)
		if err != nil {
			setupLog.Error(err, "failed to initialize tracing, continuing without it")
			shutdownTracing = func(context.Context) error { return nil }
		}
	}
	defer func() {
		if err := shutdownTracing(context.Background()); err != nil {
			setupLog.Error(err, "failed to shutdown tracing")
		}
	}()

	mgr, err := ctrl.NewManager(restConfig, mgrOptions)
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Register controllers based on mode
	if mode == modePlatform || mode == modeAll {
		operatorConfigReconciler := &operatorconfig.OperatorConfigReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
			Log:    ctrl.Log.WithName("controllers").WithName("OperatorConfig"),
		}

		if err = operatorConfigReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "OperatorConfig")
			os.Exit(1)
		}
	}

	if mode == modeBuild || mode == modeAll {
		setupBuilderCache(mgr)

		imageBuildReconciler := &imagebuild.ImageBuildReconciler{
			Client:     mgr.GetClient(),
			APIReader:  mgr.GetAPIReader(),
			Scheme:     mgr.GetScheme(),
			Log:        ctrl.Log.WithName("controllers").WithName("ImageBuild"),
			Recorder:   mgr.GetEventRecorder("imagebuild-controller"),
			AgentImage: os.Getenv("OPERATOR_IMAGE"),
		}

		if err = imageBuildReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "ImageBuild")
			os.Exit(1)
		}

		webhookDeliveryReconciler := &webhookdelivery.Reconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
			Log:    ctrl.Log.WithName("controllers").WithName("WebhookDelivery"),
		}
		if err = webhookDeliveryReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "WebhookDelivery")
			os.Exit(1)
		}

		imageReconciler := &image.ImageReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
			Log:    ctrl.Log.WithName("controllers").WithName("Image"),
		}

		if err = imageReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "Image")
			os.Exit(1)
		}

		catalogImageReconciler := &catalogimage.CatalogImageReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
			Log:    ctrl.Log.WithName("controllers").WithName("CatalogImage"),
		}

		if err = catalogImageReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "CatalogImage")
			os.Exit(1)
		}

		containerBuildReconciler := &containerbuild.ContainerBuildReconciler{
			Client:   mgr.GetClient(),
			Scheme:   mgr.GetScheme(),
			Log:      ctrl.Log.WithName("controllers").WithName("ContainerBuild"),
			Recorder: mgr.GetEventRecorder("containerbuild-controller"),
		}

		if err = containerBuildReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "ContainerBuild")
			os.Exit(1)
		}

		imageResealReconciler := &imagereseal.Reconciler{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
			Scheme:    mgr.GetScheme(),
			Log:       ctrl.Log.WithName("controllers").WithName("ImageReseal"),
			Recorder:  mgr.GetEventRecorder("imagereseal-controller"),
		}
		if err = imageResealReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "ImageReseal")
			os.Exit(1)
		}

		testRunReconciler := &testrun.Reconciler{
			Client:    mgr.GetClient(),
			APIReader: mgr.GetAPIReader(),
			Scheme:    mgr.GetScheme(),
			Recorder:  mgr.GetEventRecorder("testrun-controller"),
		}
		if err = testRunReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "TestRun")
			os.Exit(1)
		}

		workspaceReconciler := &workspace.Reconciler{
			Client:     mgr.GetClient(),
			Scheme:     mgr.GetScheme(),
			Log:        ctrl.Log.WithName("controllers").WithName("Workspace"),
			RestConfig: mgr.GetConfig(),
			AgentImage: os.Getenv("OPERATOR_IMAGE"),
			// Read agent tokens and the CA bundle from the API server, so a
			// Secret or bundle created moments ago is already visible.
			AgentReader: mgr.GetAPIReader(),
		}
		if err = workspaceReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "Workspace")
			os.Exit(1)
		}

		sibPublisher := catalogimage.NewPublisher(
			mgr.GetClient(),
			catalogimage.NewRegistryClient(),
			nil,
			ctrl.Log.WithName("controllers").WithName("ScheduledImageBuild"),
		)
		scheduledImageBuildReconciler := &scheduledimagebuild.Reconciler{
			Client:    mgr.GetClient(),
			Scheme:    mgr.GetScheme(),
			Log:       ctrl.Log.WithName("controllers").WithName("ScheduledImageBuild"),
			Recorder:  mgr.GetEventRecorder("scheduledimagebuild-controller"),
			Publisher: &catalogPublisherAdapter{publisher: sibPublisher},
		}
		if err = scheduledImageBuildReconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", "ScheduledImageBuild")
			os.Exit(1)
		}
	}

	// Health checks
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager for controller")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

func readTracingConfig(restConfig *rest.Config, s *runtime.Scheme, namespace string) (bool, string, float64, bool) {
	c, err := client.New(restConfig, client.Options{Scheme: s})
	if err != nil {
		setupLog.Info("could not create startup client for tracing config, using env vars")
		return true, "", 1.0, true
	}

	var cfg automotivev1alpha1.OperatorConfig
	key := client.ObjectKey{Name: "config", Namespace: namespace}
	if err := c.Get(context.Background(), key, &cfg); err != nil {
		setupLog.Info("could not read OperatorConfig for tracing config, using env vars",
			"name", key.Name, "namespace", key.Namespace)
		return true, "", 1.0, true
	}

	if cfg.Spec.Tracing == nil || !cfg.Spec.Tracing.Enabled {
		return false, "", 1.0, true
	}

	return true, cfg.Spec.Tracing.GetEndpoint(), cfg.Spec.Tracing.GetSamplingRatio(), cfg.Spec.Tracing.IsInsecure()
}

func setupBuilderCache(mgr ctrl.Manager) {
	if err := (&buildercache.Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: mgr.GetEventRecorder("builder-cache-controller"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "BuilderCache")
		os.Exit(1)
	}
}
