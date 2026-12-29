package buildapi

import (
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/catalog"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/bundleverify"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/imagestream"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/manifestschema"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/workspacemanifest"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/notifications"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/version"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-logr/logr"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/uuid"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var apiTracer = otel.Tracer("build-api")

func spanError(span trace.Span, err error) {
	span.RecordError(err)
	span.SetStatus(codes.Error, err.Error())
}

type traceIDContextKey struct{}

func extractTraceID(ctx context.Context) string {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		return sc.TraceID().String()
	}
	if id, ok := ctx.Value(traceIDContextKey{}).(string); ok && id != "" {
		return id
	}
	return ""
}

const (
	// Build phase constants — aliases for readability; canonical values in api/v1alpha1
	phaseCancelled = automotivev1alpha1.ImageBuildPhaseCancelled
	phaseCompleted = automotivev1alpha1.ImageBuildPhaseCompleted
	phaseFailed    = automotivev1alpha1.ImageBuildPhaseFailed
	phasePending   = automotivev1alpha1.ImageBuildPhasePending
	phaseUploading = automotivev1alpha1.ImageBuildPhaseUploading
	phaseBuilding  = automotivev1alpha1.ImageBuildPhaseBuilding
	phaseRunning   = "Running"

	// Image format constants
	formatImage  = "image"
	buildAPIName = "ado-build-api"

	// maxManifestSize is the maximum allowed manifest size in bytes.
	// Manifests are stored in ConfigMaps, which are limited by etcd's ~1MB object size.
	maxManifestSize = 900 * 1024
)

// buildProducedArtifacts reports whether artifact URLs point to real objects.
func buildProducedArtifacts(build *automotivev1alpha1.ImageBuild) bool {
	return build.Status.Phase == phaseCompleted
}

// APILimits holds configurable limits for the API server
type APILimits struct {
	MaxUploadFileSize           int64
	MaxTotalUploadSize          int64
	MaxLogStreamDurationMinutes int32
	ClientTokenExpiryDays       int32
}

// DefaultAPILimits returns the default limits
func DefaultAPILimits() APILimits {
	return APILimits{
		MaxUploadFileSize:           1 * 1024 * 1024 * 1024, // 1GB
		MaxTotalUploadSize:          2 * 1024 * 1024 * 1024, // 2GB
		MaxLogStreamDurationMinutes: 120,                    // 2 hours
		ClientTokenExpiryDays:       automotivev1alpha1.DefaultClientTokenExpiryDays,
	}
}

// APIServer provides the REST API for build operations.
type APIServer struct {
	deps                apiDependencies
	server              *http.Server
	router              *gin.Engine
	addr                string
	log                 logr.Logger
	limits              APILimits
	internalJWT         *internalJWTConfig
	externalJWT         *externalAuthenticator
	internalPrefix      string
	authConfig          *AuthenticationConfiguration // Store raw config for API exposure
	oidcClientID        string
	authConfigMu        sync.RWMutex // Protects externalJWT, authConfig, internalPrefix, oidcClientID
	lastAuthConfigCheck time.Time    // Last time we checked OperatorConfig
	refreshMu           sync.Mutex   // Serializes auth config refreshes
	progressCache       map[string]progressCacheEntry
	progressCacheMu     sync.RWMutex
	// shellPingInterval is how often a workspace shell's client is pinged;
	// zero means defaultShellPingInterval.
	shellPingInterval time.Duration
}

// externalAuthenticator is an OIDC authenticator and the function that stops
// its background issuer discovery. It is reference counted: the server holds
// one reference while the authenticator is installed and each request holds one
// while it authenticates. Whoever drops the last reference stops the discovery,
// so replacing the config never stops it mid-request, which could reject a
// token whose signing key is not cached yet.
type externalAuthenticator struct {
	authn authenticator.Token
	stop  func()
	refs  atomic.Int32
}

// newExternalAuthenticator returns an authenticator holding the server's
// reference.
func newExternalAuthenticator(authn authenticator.Token, stop func()) *externalAuthenticator {
	a := &externalAuthenticator{authn: authn, stop: stop}
	a.refs.Store(1)
	return a
}

// acquire adds a reference for a request. The caller reads the pointer under
// authConfigMu, which a config change holds when it drops the server's
// reference, so the count is never 0 when a request acquires.
func (a *externalAuthenticator) acquire() {
	a.refs.Add(1)
}

// release drops a reference and stops the discovery when it was the last.
func (a *externalAuthenticator) release() {
	if a.refs.Add(-1) == 0 {
		a.stop()
	}
}

//go:embed openapi.yaml
var embeddedOpenAPI []byte

// NewAPIServer creates a new API server
func NewAPIServer(addr string, logger logr.Logger) *APIServer {
	return NewAPIServerWithLimits(addr, logger, DefaultAPILimits())
}

// NewAPIServerWithLimits creates a new API server with custom limits
func NewAPIServerWithLimits(addr string, logger logr.Logger, limits APILimits) *APIServer {
	// Gin mode should be controlled by environment, not by which constructor is used
	if os.Getenv("GIN_MODE") == "" {
		// Default to release mode for production safety
		gin.SetMode(gin.ReleaseMode)
	}

	a := &APIServer{addr: addr, log: logger, limits: limits, deps: defaultAPIDependencies()}
	if clientID := strings.TrimSpace(os.Getenv("BUILD_API_OIDC_CLIENT_ID")); clientID != "" {
		a.oidcClientID = clientID
	}
	if cfg, err := loadInternalJWTConfig(); err != nil {
		logger.Error(err, "internal JWT configuration is invalid; internal JWT auth disabled")
	} else if cfg != nil {
		a.internalJWT = cfg
		logger.Info("internal JWT auth enabled", "issuer", cfg.issuer, "audience", cfg.audience)
	}

	// Try to load authentication configuration directly from OperatorConfig CRD
	namespace := resolveNamespace()
	logger.Info("attempting to load authentication config from OperatorConfig", "namespace", namespace)
	k8sClient, err := a.deps.getCatalogClient()
	if err == nil {
		// The authenticator discovers its issuers in the background, so it
		// outlives this call. Replacing the config stops that discovery.
		cfg, authn, prefix, err := loadAuthenticationConfigurationFromOperatorConfig(context.Background(), k8sClient, namespace)
		if err != nil {
			// If OperatorConfig doesn't exist or can't be read, log and continue without OIDC
			// This allows kubeconfig fallback to work
			logger.Info("failed to load authentication config from OperatorConfig, will use kubeconfig fallback", "namespace", namespace, "error", err)
		} else if cfg != nil {
			a.authConfig = cfg
			a.externalJWT = authn
			a.internalPrefix = prefix
			if cfg.ClientID != "" {
				a.oidcClientID = cfg.ClientID
			}
			if len(cfg.JWT) > 0 {
				if authn != nil {
					logger.Info("loaded authentication config from OperatorConfig", "jwt_count", len(cfg.JWT), "namespace", namespace, "client_id", cfg.ClientID)
				} else {
					logger.Info("OIDC configured in OperatorConfig but initialization failed, externalJWT set to nil to enable kubeconfig fallback", "jwt_count", len(cfg.JWT), "namespace", namespace)
					// Ensure externalJWT is nil so clients don't try to use OIDC tokens
					a.externalJWT = nil
				}
			} else {
				logger.Info("authentication config loaded from OperatorConfig but no JWT issuers configured", "namespace", namespace)
			}
		} else {
			logger.Info("no authentication config in OperatorConfig, will use kubeconfig fallback", "namespace", namespace)
		}
	} else {
		logger.Info("failed to create k8s client for OperatorConfig, will use kubeconfig fallback", "error", err)
	}
	a.router = a.createRouter()
	a.server = &http.Server{Addr: addr, Handler: otelhttp.NewHandler(a.router, "build-api")}
	return a
}

// LoadLimitsFromConfig loads API limits from OperatorConfig, using defaults for unset values
func LoadLimitsFromConfig(cfg *automotivev1alpha1.BuildAPIConfig) APILimits {
	limits := DefaultAPILimits()
	if cfg == nil {
		return limits
	}
	if cfg.MaxUploadFileSize > 0 {
		limits.MaxUploadFileSize = cfg.MaxUploadFileSize
	}
	if cfg.MaxTotalUploadSize > 0 {
		limits.MaxTotalUploadSize = cfg.MaxTotalUploadSize
	}
	if cfg.MaxLogStreamDurationMinutes > 0 {
		limits.MaxLogStreamDurationMinutes = cfg.MaxLogStreamDurationMinutes
	}
	if cfg.ClientTokenExpiryDays > 0 {
		limits.ClientTokenExpiryDays = cfg.ClientTokenExpiryDays
	}
	return limits
}

// Start implements manager.Runnable
func (a *APIServer) Start(ctx context.Context) error {

	go func() {
		a.log.Info("build-api listening", "addr", a.addr)
		if err := a.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			a.log.Error(err, "build-api server error")
		}
	}()

	go a.startResourceWatcher(ctx)

	<-ctx.Done()
	a.log.Info("shutting down build-api server...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := a.server.Shutdown(shutdownCtx); err != nil {
		a.log.Error(err, "build-api server forced to shutdown")
		return err
	}
	a.log.Info("build-api server exited")
	return nil
}

func (a *APIServer) createRouter() *gin.Engine {
	// Make ShouldBindJSON reject request fields the server doesn't know instead
	// of dropping them, as decodeStrict does for builds and flashes, so a caib
	// newer than the server fails on the option the server can't honour rather
	// than running without it. gin has no per-engine setting.
	binding.EnableDecoderDisallowUnknownFields = true

	router := gin.New()
	router.Use(gin.Recovery())

	// caib compares this with its own version to warn when the two are
	// different releases.
	router.Use(func(c *gin.Context) {
		c.Header(version.Header, version.String())
		c.Next()
	})

	router.Use(func(c *gin.Context) {
		reqID := uuid.New().String()
		c.Set("reqID", reqID)

		ctx := c.Request.Context()
		if sc := trace.SpanContextFromContext(ctx); !sc.IsValid() {
			var tid trace.TraceID
			_, _ = rand.Read(tid[:])
			ctx = context.WithValue(ctx, traceIDContextKey{}, tid.String())
			c.Request = c.Request.WithContext(ctx)
		}

		a.log.Info("http request", "method", c.Request.Method, "path", c.Request.URL.Path, "reqID", reqID, "traceID", extractTraceID(ctx))
		c.Next()
	})

	router.GET("/metrics", metricsHandler())

	v1 := router.Group("/v1")
	{
		v1.GET("/healthz", func(c *gin.Context) {
			c.String(http.StatusOK, "ok")
		})

		v1.GET("/openapi.yaml", func(c *gin.Context) {
			c.Data(http.StatusOK, "application/yaml", embeddedOpenAPI)
		})

		// Auth config endpoint (no auth required - needed for OIDC discovery)
		v1.GET("/auth/config", a.handleGetAuthConfig)

		buildsGroup := v1.Group("/builds")
		buildsGroup.Use(a.authMiddleware())
		{
			buildsGroup.POST("", a.wrapHandler("create build", a.createBuild))
			buildsGroup.GET("", a.wrapHandler("list builds", a.listBuilds))
			buildsGroup.GET("/:name", a.wrapNamedHandler("get build", a.getBuild))
			buildsGroup.GET("/:name/logs", a.wrapNamedHandler("logs requested", a.streamLogs))
			buildsGroup.GET("/:name/progress", a.handleGetProgress)
			buildsGroup.POST("/:name/uploads", a.wrapNamedHandler("uploads", a.uploadFiles))
			buildsGroup.POST("/:name/token", a.handleCreateBuildToken)
			buildsGroup.POST("/:name/cancel", a.wrapNamedHandler("cancel build", a.cancelBuild))
			buildsGroup.DELETE("/:name", a.wrapNamedHandler("delete build", a.deleteBuild))
		}

		flashGroup := v1.Group("/flash")
		flashGroup.Use(flashMetricsMiddleware(), a.authMiddleware())
		{
			flashGroup.POST("", a.wrapHandler("create flash", a.createFlash))
			flashGroup.GET("", a.wrapHandler("list flash jobs", a.listFlash))
			flashGroup.GET("/:name", a.wrapNamedHandler("get flash", a.getFlash))
			flashGroup.GET("/:name/logs", a.wrapNamedHandler("flash logs requested", a.streamFlashLogs))
		}

		configGroup := v1.Group("/config")
		configGroup.Use(a.authMiddleware())
		{
			configGroup.GET("", a.handleGetOperatorConfig)
		}

		containerBuildsGroup := v1.Group("/container-builds")
		containerBuildsGroup.Use(a.authMiddleware())
		{
			containerBuildsGroup.POST("", a.wrapHandler("create container build", a.createContainerBuild))
			containerBuildsGroup.GET("", a.wrapHandler("list container builds", a.listContainerBuilds))
			containerBuildsGroup.GET("/:name", a.wrapNamedHandler("get container build", a.getContainerBuild))
			containerBuildsGroup.POST("/:name/upload", a.wrapNamedHandler("container build upload", a.uploadContainerBuildContext))
			containerBuildsGroup.GET("/:name/logs", a.wrapNamedHandler("container build logs", a.streamContainerBuildLogs))
		}

		a.registerSealedRoutes(v1)

		a.registerWorkspaceRoutes(v1)

		catalogClient, err := a.deps.getCatalogClient()
		if err != nil {
			a.log.Error(err, "failed to create catalog client, catalog routes will not be available")
		} else if catalogClient != nil {
			a.log.Info("registering catalog routes")
			catalog.RegisterRoutes(v1.Group("", a.authMiddleware()), catalogClient, a.log, resolveNamespace())
		}
	}

	return router
}

// newCatalogClient returns a Kubernetes client for catalog operations
func newCatalogClient() (client.Client, error) {
	var cfg *rest.Config
	var err error
	cfg, err = rest.InClusterConfig()
	if err != nil {
		kubeconfig := os.Getenv("KUBECONFIG")
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("failed to build kube config: %w", err)
		}
	}

	scheme := runtime.NewScheme()
	if err := automotivev1alpha1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("failed to add automotive scheme: %w", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("failed to add core scheme: %w", err)
	}

	k8sClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("failed to create k8s client: %w", err)
	}
	return k8sClient, nil
}

// authError represents an authentication failure with a reason
type authError struct {
	Reason  string `json:"reason"`
	Details string `json:"details,omitempty"`
}

func (a *APIServer) handleCreateBuildToken(c *gin.Context) {
	name := c.Param("name")
	a.log.Info("token requested", "build", name, "reqID", c.GetString("reqID"))

	namespace := resolveNamespace()
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	ctx := c.Request.Context()
	build := &automotivev1alpha1.ImageBuild{}
	if err := getResourceOrFail(ctx, c, k8sClient, name, namespace, build, "build"); err != nil {
		return
	}

	// Verify the requesting user owns this build
	requester := a.resolveRequester(c)
	owner := build.Annotations[labels.RequestedBy]
	if owner != requester {
		c.JSON(http.StatusForbidden, gin.H{"error": "you can only request tokens for your own builds"})
		return
	}

	if !build.Spec.GetUseServiceAccountAuth() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "build does not use the internal registry"})
		return
	}

	if build.Status.Phase != phaseCompleted {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("build is not completed (current: %s)", build.Status.Phase)})
		return
	}

	// Determine the image ref first — only mint tokens if there's an internal image
	imageRef := build.Spec.GetExportOCI()
	if imageRef == "" {
		imageRef = build.Spec.GetContainerPush()
	}
	if imageRef == "" || !strings.HasPrefix(imageRef, defaultInternalRegistryURL+"/") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "build has no image in the internal registry"})
		return
	}

	tokenLifetime := a.resolveTokenLifetime(ctx, k8sClient, namespace)
	token, expiresAt, err := a.mintRegistryToken(ctx, c, namespace, tokenLifetime)
	if err != nil {
		a.log.Error(err, "failed to mint registry token", "build", name)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to mint registry token: %v", err)})
		return
	}

	registryHost := ""
	externalRoute, routeErr := getExternalRegistryRoute(ctx, k8sClient, namespace)
	if routeErr == nil && externalRoute != "" {
		imageRef = translateToExternalURL(imageRef, externalRoute)
		registryHost = externalRoute
	} else {
		registryHost = strings.SplitN(imageRef, "/", 2)[0]
	}

	writeJSON(c, http.StatusOK, buildcontract.TokenResponse{
		Registry:  registryHost,
		Username:  "serviceaccount",
		Token:     token,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
		Image:     imageRef,
	})
}

func (a *APIServer) deleteBuild(c *gin.Context, name string) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	namespace := resolveNamespace()
	ctx := c.Request.Context()

	build := &automotivev1alpha1.ImageBuild{}
	if err := getResourceOrFail(ctx, c, k8sClient, name, namespace, build, "build"); err != nil {
		return
	}

	requester := a.resolveRequester(c)
	owner := build.Annotations[labels.RequestedBy]
	if owner != requester {
		c.JSON(http.StatusForbidden, gin.H{"error": "you can only delete your own builds"})
		return
	}

	// Remove the tags this build pushed, and the stream once it is empty.
	if build.Spec.GetUseServiceAccountAuth() {
		if streamName, tags := resolveImageStreamRefs(build); streamName != "" {
			err := imagestream.RemoveTags(ctx, k8sClient, namespace, streamName, owner, build.Name, tags)
			switch {
			case err == nil:
			case errors.Is(err, imagestream.ErrNotOwned):
				// Retrying would not change the owner.
				a.log.Info("skipping ImageStream owned by another user", "imageStream", streamName)
			default:
				// Without the build, its tags stay until the stream's last build
				// is deleted and Kubernetes removes the stream. Keep the build,
				// so the delete can be retried.
				a.log.Error(err, "failed to clean up ImageStream", "imageStream", streamName)
				c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to remove the build's images, try again: %v", err)})
				return
			}
		}
	}

	// Delete the ImageBuild CR — Kubernetes cascading delete handles owned resources
	// (PipelineRuns, TaskRuns, PVCs, Secrets, Pods, Services, ConfigMaps)
	if err := k8sClient.Delete(ctx, build); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to delete build: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("build %q deleted", name)})
}

func cancellationRejection(build *automotivev1alpha1.ImageBuild, requester string, cancelledIsSuccess bool) (int, string) {
	if build.Annotations[labels.RequestedBy] != requester {
		return http.StatusForbidden, "you can only cancel your own builds"
	}
	if build.Status.Phase == phaseCancelled && cancelledIsSuccess {
		return 0, ""
	}
	switch build.Status.Phase {
	case "", phasePending, phaseUploading, phaseBuilding:
		return 0, ""
	}
	return http.StatusConflict, fmt.Sprintf("build is in %q phase and cannot be cancelled", build.Status.Phase)
}

func (a *APIServer) cancelBuild(c *gin.Context, name string) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	namespace := resolveNamespace()
	ctx := c.Request.Context()

	build := &automotivev1alpha1.ImageBuild{}
	if err := getResourceOrFail(ctx, c, k8sClient, name, namespace, build, "build"); err != nil {
		return
	}

	requester := a.resolveRequester(c)
	if status, message := cancellationRejection(build, requester, false); status != 0 {
		c.JSON(status, gin.H{"error": message})
		return
	}

	if build.Status.PipelineRunName != "" {
		pipelineRun := &tektonv1.PipelineRun{}
		prKey := types.NamespacedName{Name: build.Status.PipelineRunName, Namespace: namespace}
		if err := k8sClient.Get(ctx, prKey, pipelineRun); err != nil {
			if !k8serrors.IsNotFound(err) {
				c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error fetching PipelineRun: %v", err)})
				return
			}
		} else if pipelineRun.Status.CompletionTime != nil {
			c.JSON(http.StatusConflict, gin.H{
				"error": "build has already completed; refresh and retry",
			})
			return
		} else if pipelineRun.Status.CompletionTime == nil {
			pipelineRun.Spec.Status = tektonv1.PipelineRunSpecStatusCancelled
			if err := k8sClient.Update(ctx, pipelineRun); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to cancel PipelineRun: %v", err)})
				return
			}
		}
	}

	if build.Annotations == nil {
		build.Annotations = map[string]string{}
	}
	build.Annotations[terminal.CancellationAnnotation] = labels.ValueTrue
	err = k8sClient.Update(ctx, build)
	var retryStatus int
	var retryMessage string
	if k8serrors.IsConflict(err) {
		key := client.ObjectKeyFromObject(build)
		err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			fresh := &automotivev1alpha1.ImageBuild{}
			if err := k8sClient.Get(ctx, key, fresh); err != nil {
				return err
			}
			retryStatus, retryMessage = cancellationRejection(fresh, requester, true)
			if retryStatus != 0 {
				return nil
			}
			if fresh.Status.Phase == phaseCancelled {
				return nil
			}
			if fresh.Annotations == nil {
				fresh.Annotations = map[string]string{}
			}
			fresh.Annotations[terminal.CancellationAnnotation] = labels.ValueTrue
			return k8sClient.Update(ctx, fresh)
		})
	}
	if retryStatus != 0 {
		c.JSON(retryStatus, gin.H{"error": retryMessage})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to request cancellation: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("build %q cancelled", name)})
}

// resolveRegistryForBuild handles registry setup for both internal and external registry builds.
// It returns envSecretRef, pushSecretName, and an error (non-nil means the response was already written).
func (a *APIServer) resolveRegistryForBuild(
	ctx context.Context, c *gin.Context, k8sClient client.Client,
	namespace string, req *buildcontract.BuildRequest,
) (string, string, error) {
	if req.UseInternalRegistry {
		pushSecretName, err := a.setupInternalRegistryBuild(ctx, c, k8sClient, namespace, req)
		if err != nil {
			return "", "", err
		}

		// Hybrid: container pushed to external registry, disk to internal.
		// Create external registry secret for the container push workspace.
		if req.ContainerPush != "" && req.RegistryCredentials != nil && req.RegistryCredentials.Enabled {
			envSecretRef, err := createRegistrySecret(ctx, k8sClient, namespace, req.Name, req.RegistryCredentials)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return "", "", err
			}
			return envSecretRef, pushSecretName, nil
		}

		// The push Secret also backs the pipeline's registry-auth workspace.
		return pushSecretName, pushSecretName, nil
	}

	envSecretRef, pushSecretName, err := setupBuildSecrets(ctx, k8sClient, namespace, req)
	if err != nil {
		if k8serrors.IsAlreadyExists(err) {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return "", "", err
	}
	return envSecretRef, pushSecretName, nil
}

// setupInternalRegistryBuild validates and configures internal registry push,
// returning the name of the push Secret it creates.
func (a *APIServer) setupInternalRegistryBuild(
	ctx context.Context, c *gin.Context, k8sClient client.Client,
	namespace string, req *buildcontract.BuildRequest,
) (string, error) {
	if req.Reproducible {
		c.JSON(http.StatusBadRequest, gin.H{"error": "reproducible builds cannot use internal registry (OCI referrers not supported)"})
		return "", fmt.Errorf("validation error")
	}
	// Resolve external route (validates registry is reachable)
	if _, err := getExternalRegistryRoute(ctx, k8sClient, namespace); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return "", err
	}

	// A build's own stream holds only its images, under fixed tags. Builds that
	// share a stream (--image-name) default to their own name as the tag, so
	// they don't overwrite each other's images.
	imageName := cmp.Or(req.InternalRegistryImageName, req.Name)
	tag := req.InternalRegistryTag
	if tag == "" && req.InternalRegistryImageName != "" {
		tag = req.Name
	}
	internalRef := func(tag string) string {
		return generateRegistryImageRef(defaultInternalRegistryURL, namespace, imageName, tag)
	}

	// Set concrete URLs based on build mode.
	// When ContainerPush is already set (hybrid: external container push),
	// keep it and only generate internal URLs for what's missing.
	externalContainerPush := req.ContainerPush != ""
	if req.Mode.IsBootc() && !req.ResolveOnly {
		if !externalContainerPush {
			req.ContainerPush = internalRef(cmp.Or(tag, "bootc"))
		}
		// Flash requires a disk image
		if req.FlashEnabled {
			req.BuildDiskImage = true
		}
		if req.BuildDiskImage {
			// The disk shares the container's stream, so it needs a tag of its own.
			diskTag := "disk"
			if tag != "" {
				diskTag = tag + "-disk"
			}
			req.ExportOCI = internalRef(diskTag)
		}
	} else {
		// Traditional and disk builds push their disk image, and resolutions
		// in any mode their lockfile, as an OCI artifact.
		req.ExportOCI = internalRef(cmp.Or(tag, "disk"))
	}

	// Pre-create ImageStream for internal registry pushes.
	// All images (bootc container and disk) share the same ImageStream,
	// distinguished by tag.
	needsImageStream := !externalContainerPush || req.BuildDiskImage || !req.Mode.IsBootc()
	if needsImageStream {
		if _, err := imagestream.Ensure(ctx, k8sClient, namespace, imageName, a.resolveRequester(c)); err != nil {
			c.JSON(imageStreamErrorStatus(err), gin.H{"error": err.Error()})
			return "", err
		}
	}

	// Create auth secret from SA token
	restCfg, err := a.deps.getRESTConfigFromRequest(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error getting REST config: %v", err)})
		return "", err
	}
	tokenLifetime := a.resolveTokenLifetime(ctx, k8sClient, namespace)
	secretName, err := a.deps.createInternalRegistrySecret(ctx, restCfg, namespace, req.Name, tokenLifetime)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return "", err
	}
	return secretName, nil
}

// errWorkspaceLookup is returned by resolveExtraRepos when a workspace lookup
// fails for a reason other than NotFound (API-server/RBAC errors). It is mapped
// to a 500 by applyExtraRepos, and its message carries no raw error detail so
// nothing about the cluster is leaked to the client.
var errWorkspaceLookup = errors.New("failed to look up workspace")

// repoEntry is one repo in the extra_repos and extra_build_repos defines. Only
// --local-repo sets Priority; other repos keep DNF's default.
type repoEntry struct {
	ID       string `json:"id"`
	BaseURL  string `json:"baseurl"`
	Priority *int   `json:"priority,omitempty"`
}

// resolveExtraRepos processes --extra-repo flags (workspace:path pairs) and a
// workspace --local-repo (DNF priority 1), serves each repo from its
// workspace's file server, and injects the repos into the image and build
// depsolver CustomDefs. Repos must be under /workspace/export,
// the only directory the file server serves. Every referenced workspace is
// validated (ownership, running, pod IP) before any server is started, so an
// unauthorized or invalid entry rejects the whole request before any exec
// occurs.
func (a *APIServer) resolveExtraRepos(ctx context.Context, k8sClient client.Client, requester string, req *buildcontract.BuildRequest) error {
	type requestedRepo struct {
		flag     string
		entry    string
		priority *int
	}
	requested := make([]requestedRepo, 0, len(req.ExtraRepos)+1)
	for _, entry := range req.ExtraRepos {
		requested = append(requested, requestedRepo{flag: "--extra-repo", entry: entry})
	}
	if req.LocalWorkspaceRepo != "" {
		requested = append(requested, requestedRepo{flag: "--local-repo", entry: req.LocalWorkspaceRepo, priority: new(1)})
	}
	if len(requested) == 0 {
		return nil
	}

	namespace := resolveNamespace()

	// resolvedRepo carries everything needed to serve a repo, gathered in a
	// validation pass that completes before any side effects run.
	type resolvedRepo struct {
		wsName   string
		ws       *automotivev1alpha1.Workspace
		podIP    string
		urlPath  string
		priority *int
	}
	resolved := make([]resolvedRepo, 0, len(requested))

	// validate every entry (path, ownership, running, pod IP). No side
	// effects here, so a later unauthorized/invalid entry rejects the request
	// before any server is started.
	for _, repo := range requested {
		parts := strings.SplitN(repo.entry, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("invalid %s %q: must be workspace-name:/path", repo.flag, repo.entry)
		}
		wsName, repoPath := parts[0], parts[1]
		urlPath, ok := workspacemanifest.ExportURLPath(repoPath)
		if !ok {
			return fmt.Errorf("invalid %s %q: only %s is served to builds: move the repo under %s and pass %s:%s/<dir>",
				repo.flag, repo.entry, workspacemanifest.WorkspaceExportRoot, workspacemanifest.WorkspaceExportRoot, wsName, workspacemanifest.WorkspaceExportRoot)
		}

		// Look up the workspace
		ws := &automotivev1alpha1.Workspace{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: wsName}, ws); err != nil {
			if k8serrors.IsNotFound(err) {
				return fmt.Errorf("workspace %q not found", wsName)
			}
			// Log the real cause server-side; return a sentinel with no raw
			// error detail so applyExtraRepos can map it to a 500 without
			// leaking cluster internals to the client.
			a.log.Error(err, "failed to look up workspace for extra-repo", "workspace", wsName)
			return fmt.Errorf("%w %q", errWorkspaceLookup, wsName)
		}
		// Ownership check: a build may only reference extra repos from
		// workspaces owned by the requester. On mismatch, return the exact
		// same error as the missing-workspace case above so a caller cannot
		// tell whether the name exists.
		if ws.Spec.Owner != requester {
			return fmt.Errorf("workspace %q not found", wsName)
		}
		if ws.Status.Phase != phaseRunning {
			return fmt.Errorf("workspace %q is not running (phase: %s)", wsName, ws.Status.Phase)
		}

		pod := &corev1.Pod{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ws.Status.PodName}, pod); err != nil {
			return fmt.Errorf("workspace pod %q not found: %w", ws.Status.PodName, err)
		}
		podIP := pod.Status.PodIP
		if podIP == "" {
			return fmt.Errorf("workspace pod %q has no IP", ws.Status.PodName)
		}

		resolved = append(resolved, resolvedRepo{
			wsName:   wsName,
			ws:       ws,
			podIP:    podIP,
			urlPath:  urlPath,
			priority: repo.priority,
		})
	}

	// grant this build each workspace's files once and build the repo list
	// now that every entry has passed validation. Repos from the same
	// workspace get numbered IDs so they don't collide.
	operatorConfig, _ := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	ttl := workspaceFileGrantTTL(operatorConfig)
	granted := make(map[string]string, len(resolved))
	perWorkspace := make(map[string]int, len(resolved))
	repos := make([]repoEntry, 0, len(resolved))
	for _, r := range resolved {
		base, ok := granted[r.wsName]
		if !ok {
			var err error
			if base, err = a.grantWorkspaceFiles(ctx, k8sClient, r.ws, r.podIP, ttl); err != nil {
				return fmt.Errorf("granting this build access to workspace %q: %w", r.wsName, err)
			}
			granted[r.wsName] = base
		}

		perWorkspace[r.wsName]++
		id := "workspace-" + r.wsName
		if n := perWorkspace[r.wsName]; n > 1 {
			id = fmt.Sprintf("%s-%d", id, n)
		}
		repoURL := base + r.urlPath
		repos = append(repos, repoEntry{ID: id, BaseURL: repoURL, Priority: r.priority})
		a.log.Info("Extra repo configured", "workspace", r.wsName, "path", r.urlPath)
	}

	reposJSON, err := json.Marshal(repos)
	if err != nil {
		return fmt.Errorf("marshaling extra_repos: %w", err)
	}
	appendWorkspaceRepoCustomDefs(req, reposJSON)
	return nil
}

func appendWorkspaceRepoCustomDefs(req *buildcontract.BuildRequest, reposJSON []byte) {
	repos := string(reposJSON)
	req.CustomDefs = append(req.CustomDefs,
		fmt.Sprintf("extra_repos=%s", repos),
		fmt.Sprintf("extra_build_repos=%s", repos),
	)
}

func validateOCIRepoImages(refs []string) error {
	if len(refs) > 1 {
		return fmt.Errorf("too many OCI repo images: %d exceeds maximum of 1", len(refs))
	}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return fmt.Errorf("OCI repo image ref is empty")
		}
		if _, err := name.ParseReference(ref); err != nil {
			return fmt.Errorf("invalid OCI repo image ref %q: %w", ref, err)
		}
	}
	return nil
}

// resolveOCIRepoImages validates the OCI repo image ref and injects a file:// extra_repos
// entry into CustomDefs. If workspace extra_repos already exist in CustomDefs, the
// OCI entry is merged into the same JSON array.
func resolveOCIRepoImages(req *buildcontract.BuildRequest) error {
	if len(req.OCIRepoImages) == 0 {
		return nil
	}
	if err := validateOCIRepoImages(req.OCIRepoImages); err != nil {
		return err
	}

	ref := strings.TrimSpace(req.OCIRepoImages[0])
	entry := repoEntry{
		ID:      tasks.OCIRepoVolumeName,
		BaseURL: "file://" + tasks.OCIRepoMountPath,
	}
	if req.LocalRepo {
		p := 1
		entry.Priority = &p
	}
	ociRepos := []repoEntry{entry}

	// Check if extra_repos already exists in CustomDefs (from workspace repos).
	// If so, merge OCI entries into the existing array.
	const prefix = "extra_repos="
	mergedIdx := -1
	for i, def := range req.CustomDefs {
		if strings.HasPrefix(def, prefix) {
			mergedIdx = i
			break
		}
	}

	if mergedIdx >= 0 {
		// Parse existing extra_repos JSON and append OCI entries
		existingJSON := req.CustomDefs[mergedIdx][len(prefix):]
		var existing []repoEntry //nolint:prealloc // length comes from JSON, not ociRepos
		if err := json.Unmarshal([]byte(existingJSON), &existing); err != nil {
			return fmt.Errorf("parsing existing extra_repos: %w", err)
		}
		merged := existing[:0]
		for _, repo := range existing {
			if repo.ID != tasks.OCIRepoVolumeName {
				merged = append(merged, repo)
			}
		}
		merged = append(merged, ociRepos...)
		mergedJSON, err := json.Marshal(merged)
		if err != nil {
			return fmt.Errorf("marshaling merged extra_repos: %w", err)
		}
		req.CustomDefs[mergedIdx] = prefix + string(mergedJSON)
	} else {
		// No existing extra_repos — create a new entry
		reposJSON, err := json.Marshal(ociRepos)
		if err != nil {
			return fmt.Errorf("marshaling OCI extra_repos: %w", err)
		}
		req.CustomDefs = append(req.CustomDefs, prefix+string(reposJSON))
	}

	req.OCIRepoImages[0] = ref
	return nil
}

type workspaceBuildResolution struct {
	CachePVC string
	FileURL  string
	Running  bool
}

// resolveWorkspaceForBuild resolves a workspace reference for a build:
// - Finds the workspace or auto-creates it if it doesn't exist
// - Creates/finds a build-cache PVC for osbuild checkpoint persistence
// - Serves /workspace/export over HTTP from the workspace pod and injects workspace_url as a custom define
func (a *APIServer) resolveWorkspaceForBuild(ctx context.Context, k8sClient client.Client, namespace, wsName, requester string, req *buildcontract.BuildRequest) (workspaceBuildResolution, error) {
	var res workspaceBuildResolution
	operatorConfig, _ := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	var wsConfig *automotivev1alpha1.WorkspacesConfig
	if operatorConfig != nil {
		wsConfig = operatorConfig.Spec.Workspaces
	}

	ws := &automotivev1alpha1.Workspace{}
	err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: wsName}, ws)
	if err != nil {
		if !k8serrors.IsNotFound(err) {
			return workspaceBuildResolution{}, fmt.Errorf("checking workspace %q: %w", wsName, err)
		}
		// Auto-create workspace with defaults from OperatorConfig
		ws = &automotivev1alpha1.Workspace{
			ObjectMeta: metav1.ObjectMeta{
				Name:      wsName,
				Namespace: namespace,
			},
			Spec: automotivev1alpha1.WorkspaceSpec{
				Architecture: string(req.Architecture),
				Owner:        requester,
				PVCSize:      wsConfig.GetPVCSize(),
				StorageClass: wsConfig.GetStorageClass(),
				NodeSelector: wsConfig.GetNodeSelector(),
			},
		}
		if err := k8sClient.Create(ctx, ws); err != nil {
			return workspaceBuildResolution{}, fmt.Errorf("creating workspace %q: %w", wsName, err)
		}
		a.log.Info("Auto-created workspace for build", "workspace", wsName, "requester", requester)
	} else {
		if ws.Spec.Owner != requester {
			return workspaceBuildResolution{}, fmt.Errorf("workspace %q not found", wsName)
		}
	}

	// Grant this build the workspace's /workspace/export and inject
	// workspace_url for manifest use (e.g. add_files: [{path: /usr/bin/foo,
	// url: $workspace_url/my-binary}] fetches /workspace/export/my-binary).
	if ws.Status.Phase == phaseRunning && ws.Status.PodName != "" {
		res.Running = true
		pod := &corev1.Pod{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ws.Status.PodName}, pod); err == nil && pod.Status.PodIP != "" {
			wsURL, err := a.grantWorkspaceFiles(ctx, k8sClient, ws, pod.Status.PodIP, workspaceFileGrantTTL(operatorConfig))
			if err != nil {
				a.log.Error(err, "Failed to grant workspace files to build", "workspace", wsName)
			} else {
				req.CustomDefs = append(req.CustomDefs, fmt.Sprintf("workspace_url=%s", wsURL))
				a.log.Info("Workspace files granted to build", "workspace", wsName)
				res.FileURL = wsURL
			}
		}
	}

	// Find existing build-cache PVC via labels, or create a new one
	buildCacheLabels := map[string]string{
		labels.Workspace: wsName,
		labels.Component: "build-cache",
	}
	pvcList := &corev1.PersistentVolumeClaimList{}
	if err := k8sClient.List(ctx, pvcList,
		client.InNamespace(namespace),
		client.MatchingLabels(buildCacheLabels),
	); err != nil {
		return workspaceBuildResolution{}, fmt.Errorf("listing build-cache PVCs: %w", err)
	}
	for i := range pvcList.Items {
		if pvcList.Items[i].DeletionTimestamp == nil {
			res.CachePVC = pvcList.Items[i].Name
			return res, nil
		}
	}

	// Determine cache PVC size and storage class from OperatorConfig
	cacheSize := "20Gi"
	var storageClassName *string
	if wsConfig != nil {
		if wsConfig.BuildCacheSize != "" {
			cacheSize = wsConfig.BuildCacheSize
		}
		if sc := wsConfig.GetStorageClass(); sc != "" {
			storageClassName = &sc
		}
	}
	cacheSizeQty, err := resource.ParseQuantity(cacheSize)
	if err != nil {
		return workspaceBuildResolution{}, fmt.Errorf("invalid buildCacheSize %q: %w", cacheSize, err)
	}

	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: wsName + "-build-cache-",
			Namespace:    namespace,
			Labels:       buildCacheLabels,
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: automotivev1alpha1.GroupVersion.String(),
					Kind:       "Workspace",
					Name:       ws.Name,
					UID:        ws.UID,
				},
			},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: storageClassName,
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: cacheSizeQty,
				},
			},
		},
	}
	if err := k8sClient.Create(ctx, pvc); err != nil {
		return workspaceBuildResolution{}, fmt.Errorf("creating build-cache PVC: %w", err)
	}

	a.log.Info("Created build-cache PVC", "workspace", wsName, "pvc", pvc.Name, "size", cacheSize)
	res.CachePVC = pvc.Name
	return res, nil
}

func (a *APIServer) bindWorkspaceToBuild(
	ctx context.Context,
	c *gin.Context,
	span trace.Span,
	k8sClient client.Client,
	namespace, requester string,
	req *buildcontract.BuildRequest,
) (string, []workspacemanifest.WorkspaceHydrateRef, bool) {
	wsRes, wsErr := a.resolveWorkspaceForBuild(ctx, k8sClient, namespace, req.Workspace, requester, req)
	if wsErr != nil {
		spanError(span, wsErr)
		c.JSON(http.StatusBadRequest, gin.H{"error": wsErr.Error()})
		return "", nil, true
	}
	rewritten, refs, applyErr := workspacemanifest.ApplyWorkspaceManifest(req.Manifest, wsRes.FileURL, wsRes.Running)
	if applyErr != nil {
		spanError(span, applyErr)
		c.JSON(http.StatusBadRequest, gin.H{"error": applyErr.Error()})
		return "", nil, true
	}
	req.Manifest = rewritten
	return wsRes.CachePVC, refs, false
}

func (a *APIServer) applyWorkspaceOnCreate(
	ctx context.Context,
	c *gin.Context,
	span trace.Span,
	k8sClient client.Client,
	namespace, requestedBy string,
	req *buildcontract.BuildRequest,
	needsUpload bool,
) (string, []workspacemanifest.WorkspaceHydrateRef, bool, bool) {
	if req.Workspace == "" {
		return "", nil, needsUpload, false
	}
	pvcName, refs, failed := a.bindWorkspaceToBuild(ctx, c, span, k8sClient, namespace, requestedBy, req)
	if failed {
		return "", nil, needsUpload, true
	}
	if len(refs) > 0 {
		needsUpload = true
	}
	return pvcName, refs, needsUpload || manifestNeedsUpload(req.Manifest), false
}

func setWorkspaceUploadAnnotations(annotations map[string]string, hydrateRefs []workspacemanifest.WorkspaceHydrateRef, req *buildcontract.BuildRequest) error {
	if len(hydrateRefs) > 0 {
		raw, err := json.Marshal(hydrateRefs)
		if err != nil {
			return err
		}
		if len(raw) > maxWorkspaceHydrateBytes {
			return fmt.Errorf("%w: %d bytes (max %d); use a broader source_glob or fewer add_files entries",
				ErrWorkspaceHydratePlanTooLarge, len(raw), maxWorkspaceHydrateBytes)
		}
		annotations[labels.WorkspaceHydrate] = string(raw)
	}
	if req.HasLocalFiles {
		annotations[labels.AwaitClientUploads] = labels.ValueTrue
	} else if req.Workspace != "" {
		// New caib with --workspace does not POST /uploads for /workspace paths.
		// Tell the controller not to wait for a client that is never coming.
		annotations[labels.ClientSkipsUploads] = labels.ValueTrue
	}
	return nil
}

// buildAIBSpec creates AIBSpec configuration from build request
// resolveTaskBundleRef resolves and optionally verifies the Tekton Bundle reference.
// Returns the validated ref, an HTTP status code, and error.
func (a *APIServer) resolveTaskBundleRef(ctx context.Context, k8sClient client.Client, namespace string, req *buildcontract.BuildRequest) (string, int, error) {
	if !req.SecureBuild {
		return "", 0, nil
	}

	operatorConfig, err := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	if err != nil {
		return "", http.StatusInternalServerError, fmt.Errorf("secureBuild requested but OperatorConfig could not be read: %w", err)
	}
	if operatorConfig == nil {
		return "", http.StatusInternalServerError, fmt.Errorf("secureBuild requested but OperatorConfig is nil")
	}

	var ref string
	if req.TaskBundleRef != "" {
		ref = strings.TrimSpace(req.TaskBundleRef)
		if !digestPinnedRef.MatchString(ref) {
			return "", http.StatusBadRequest, fmt.Errorf("taskBundleRef must be digest-pinned (image@sha256:<64 hex>), got %q", ref)
		}
	} else {
		if operatorConfig.Spec.OSBuilds == nil || operatorConfig.Spec.OSBuilds.TaskBundleRef == "" {
			return "", http.StatusBadRequest, fmt.Errorf("secureBuild requested but OperatorConfig.spec.osBuilds.taskBundleRef is not set")
		}
		ref = strings.TrimSpace(operatorConfig.Spec.OSBuilds.TaskBundleRef)
		if !digestPinnedRef.MatchString(ref) {
			return "", http.StatusBadRequest, fmt.Errorf("secureBuild requires a digest-pinned taskBundleRef (must match image@sha256:<64 hex>), got %q", ref)
		}
	}

	if status, err := verifyTaskBundle(ctx, k8sClient, namespace, operatorConfig, ref); err != nil {
		return "", status, err
	}

	return ref, 0, nil
}

func verifyTaskBundle(ctx context.Context, k8sClient client.Client, namespace string, operatorConfig *automotivev1alpha1.OperatorConfig, bundleRef string) (int, error) {
	if operatorConfig.Spec.OSBuilds == nil || !operatorConfig.Spec.OSBuilds.TaskBundleVerify {
		return 0, nil
	}

	pubKeyPEM, err := bundleverify.FetchCosignPublicKey(ctx, k8sClient, operatorConfig.Spec.OSBuilds.TaskBundleCosignKeyRef, namespace)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("taskBundleVerify is enabled but cosign key is unavailable: %w", err)
	}

	registryOpts := ociremote.WithRemoteOptions(remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err := bundleverify.VerifyBundle(ctx, bundleRef, pubKeyPEM, registryOpts); err != nil {
		return http.StatusForbidden, fmt.Errorf("task bundle signature verification failed: %w", err)
	}

	return 0, nil
}

func verifyWorkspaceImage(ctx context.Context, k8sClient client.Client, namespace string, wsConfig *automotivev1alpha1.WorkspacesConfig, imageRef string, imagePullSecrets []corev1.LocalObjectReference) (int, error) {
	if wsConfig == nil || !wsConfig.ImageVerify {
		return 0, nil
	}

	pubKeyPEM, err := bundleverify.FetchCosignPublicKey(ctx, k8sClient, wsConfig.ImageCosignKeyRef, namespace)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("imageVerify is enabled but cosign key is unavailable: %w", err)
	}

	keychain, err := bundleverify.KeychainFromPullSecrets(ctx, k8sClient, namespace, imagePullSecrets)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("building registry keychain: %w", err)
	}
	registryOpts := ociremote.WithRemoteOptions(remote.WithAuthFromKeychain(keychain))
	if err := bundleverify.VerifyBundle(ctx, imageRef, pubKeyPEM, registryOpts); err != nil {
		return http.StatusForbidden, fmt.Errorf("workspace image signature verification failed: %w", err)
	}

	return 0, nil
}

func (a *APIServer) validateManifestSchema(c *gin.Context, span trace.Span, req *buildcontract.BuildRequest) bool {
	result, err := manifestschema.ValidateFromImage(req.AutomotiveImageBuilder, []byte(req.Manifest))
	if err != nil {
		a.log.Info("Skipping manifest schema validation", "error", err, "reqID", c.GetString("reqID"))
		return true
	}
	if !result.Valid {
		spanError(span, fmt.Errorf("%s", result.Error()))
		c.JSON(http.StatusBadRequest, gin.H{"error": result.Error()})
		return false
	}
	return true
}

func (a *APIServer) applyExtraRepos(ctx context.Context, c *gin.Context, span trace.Span, k8sClient client.Client, requester string, req *buildcontract.BuildRequest) bool {
	if err := a.resolveExtraRepos(ctx, k8sClient, requester, req); err != nil {
		spanError(span, err)
		if errors.Is(err, errWorkspaceLookup) {
			// Server-side failure (API-server/RBAC): 500, generic message.
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve extra repositories"})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false
	}
	return true
}

// applyAllExtraRepos resolves workspace extra repos and OCI RPM repo images,
// merging both into a single extra_repos CustomDef entry.
func (a *APIServer) applyAllExtraRepos(ctx context.Context, c *gin.Context, span trace.Span, k8sClient client.Client, requester string, req *buildcontract.BuildRequest) bool {
	if !a.applyExtraRepos(ctx, c, span, k8sClient, requester, req) {
		return false
	}
	if err := resolveOCIRepoImages(req); err != nil {
		spanError(span, err)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false
	}
	return true
}

// getClientAndResolveImage returns the requester's client and the build
// namespace, then sets the request's AIB image: the cluster's OperatorConfig image when none was
// requested, rather than pinning the built-in default over it (#838). It then
// validates the manifest against that image.
func (a *APIServer) getClientAndResolveImage(c *gin.Context, span trace.Span, req *buildcontract.BuildRequest) (client.Client, string, bool) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		spanError(span, err)
		return nil, "", false
	}
	namespace := resolveNamespace()
	aibImage, err := a.resolveAIBImage(c.Request.Context(), k8sClient, namespace, req.AutomotiveImageBuilder)
	if err != nil {
		spanError(span, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, "", false
	}
	req.AutomotiveImageBuilder = aibImage
	if req.GitSource == nil && !a.validateManifestSchema(c, span, req) {
		return nil, "", false
	}
	return k8sClient, namespace, true
}

func (a *APIServer) prepareBuildRequest(c *gin.Context, span trace.Span, req *buildcontract.BuildRequest) (bool, bool) {
	if !bindOperationRequest(c, req) {
		return false, false
	}
	needsUpload := req.HasLocalFiles || manifestNeedsUpload(req.Manifest)
	if err := validateBuildRequest(req); err != nil {
		spanError(span, err)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false, false
	}
	if err := applyBuildDefaults(req); err != nil {
		spanError(span, err)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false, false
	}
	return needsUpload, true
}

func (a *APIServer) createBuild(c *gin.Context) {
	ctx, span := apiTracer.Start(c.Request.Context(), "createBuild")
	defer span.End()
	c.Request = c.Request.WithContext(ctx)

	var req buildcontract.BuildRequest
	needsUpload, ok := a.prepareBuildRequest(c, span, &req)
	if !ok {
		return
	}

	k8sClient, namespace, ok := a.getClientAndResolveImage(c, span, &req)
	if !ok {
		return
	}

	requestedBy := a.resolveRequester(c)
	if httpErr := checkBuildCredentials(ctx, k8sClient, namespace, requestedBy, &req); httpErr != nil {
		c.JSON(httpErr.code, gin.H{"error": httpErr.message})
		return
	}

	if httpErr := a.validateCallbackAdmission(ctx, k8sClient, namespace, req.Callback); httpErr != nil {
		spanError(span, errors.New(httpErr.message))
		c.JSON(httpErr.code, gin.H{"error": httpErr.message})
		return
	}

	effectiveTTL, ttlErr := a.resolveAndClampTTL(ctx, k8sClient, namespace, req.TTL)
	if ttlErr != nil {
		spanError(span, ttlErr)
		c.JSON(http.StatusBadRequest, gin.H{"error": ttlErr.Error()})
		return
	}

	// Resolve workspace extra repos and OCI RPM repo images.
	// OCI resolution runs second so it can merge into the same extra_repos array.
	if !a.applyAllExtraRepos(ctx, c, span, k8sClient, requestedBy, &req) {
		return
	}

	// Append a short random suffix to ensure unique names for parallel builds
	req.Name = fmt.Sprintf("%s-%s", req.Name, uuid.New().String()[:5])
	span.SetAttributes(attribute.String("build.name", req.Name))

	taskBundleRef, bundleStatus, bundleErr := a.resolveTaskBundleRef(ctx, k8sClient, namespace, &req)
	if bundleErr != nil {
		spanError(span, bundleErr)
		c.JSON(bundleStatus, gin.H{"error": bundleErr.Error()})
		return
	}

	if err := validateRestoreSourcesRef(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	buildCachePVCName, hydrateRefs, needsUpload, wsFailed := a.applyWorkspaceOnCreate(
		ctx, c, span, k8sClient, namespace, requestedBy, &req, needsUpload)
	if wsFailed {
		return
	}

	existing := &automotivev1alpha1.ImageBuild{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: req.Name, Namespace: namespace}, existing); err == nil {
		conflictErr := fmt.Errorf("ImageBuild %s already exists", req.Name)
		spanError(span, conflictErr)
		c.JSON(http.StatusConflict, gin.H{"error": conflictErr.Error()})
		return
	} else if !k8serrors.IsNotFound(err) {
		spanError(span, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error checking existing build: %v", err)})
		return
	}

	buildLabels := map[string]string{
		labels.ManagedBy:    labels.ValueBuildAPI,
		labels.PartOf:       labels.ValueAutomotiveDev,
		labels.CreatedBy:    labels.ValueBuildAPICreator,
		labels.Distro:       string(req.Distro),
		labels.Target:       string(req.Target),
		labels.Architecture: string(req.Architecture),
	}

	envSecretRef, pushSecretName, apiErr := a.resolveRegistryForBuild(ctx, c, k8sClient, namespace, &req)
	if apiErr != nil {
		spanError(span, apiErr)
		return
	}

	var flashSpec *automotivev1alpha1.FlashSpec
	var flashSecretName string
	if req.FlashEnabled {
		if req.FlashClientConfig == "" {
			flashErr := fmt.Errorf("flash enabled but client config is required")
			spanError(span, flashErr)
			c.JSON(http.StatusBadRequest, gin.H{"error": flashErr.Error()})
			return
		}
		flashSecretName = req.Name + "-jumpstarter-client"
		if err := createFlashClientSecret(ctx, k8sClient, namespace, flashSecretName, req.FlashClientConfig); err != nil {
			spanError(span, err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error creating flash client secret: %v", err)})
			return
		}
		flashSpec = &automotivev1alpha1.FlashSpec{
			ClientConfigSecretRef: flashSecretName,
			LeaseDuration:         req.FlashLeaseDuration,
			LeaseName:             req.FlashLeaseName,
			FlashCmd:              req.FlashCmd,
			ExporterSelector:      req.FlashExporterSelector,
			ExporterName:          req.FlashExporterName,
			LeaseTags:             req.FlashLeaseTags,
		}
	}

	if err := resolveS3Credentials(ctx, k8sClient, &req, namespace); err != nil {
		if flashSecretName != "" {
			orphan := &corev1.Secret{}
			orphan.Name = flashSecretName
			orphan.Namespace = namespace
			if delErr := k8sClient.Delete(ctx, orphan); delErr != nil {
				a.log.Error(delErr, "failed to clean up flash client secret", "secret", flashSecretName)
			}
		}
		spanError(span, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	traceID := extractTraceID(ctx)
	annotations := map[string]string{
		automotivev1alpha1.AnnotationRequestedBy: requestedBy,
		automotivev1alpha1.AnnotationTraceID:     traceID,
	}
	if req.ArchitectureFallback != "" {
		annotations[labels.DefaultArchitecture] = string(req.ArchitectureFallback)
	}
	if req.GitSource != nil && req.Architecture != "" {
		annotations[labels.ArchitectureSource] = "explicit"
	}
	callbackSecretRef := ""
	if req.Callback != nil {
		callbackSecretRef = notifications.CallbackSecretName(notifications.SubjectImageBuild, req.Name, uuid.NewString())
		annotations[notifications.AnnotationCallbackInitializing] = labels.ValueTrue
	}
	if req.Reproducible && taskBundleRef != "" {
		annotations[automotivev1alpha1.AnnotationTaskBundleRef] = taskBundleRef
	}
	if err := setWorkspaceUploadAnnotations(annotations, hydrateRefs, &req); err != nil {
		spanError(span, err)
		if errors.Is(err, ErrWorkspaceHydratePlanTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encode workspace hydrate plan"})
		}
		return
	}

	imageBuild := &automotivev1alpha1.ImageBuild{
		ObjectMeta: metav1.ObjectMeta{
			Name:        req.Name,
			Namespace:   namespace,
			Labels:      buildLabels,
			Annotations: annotations,
		},
		Spec: automotivev1alpha1.ImageBuildSpec{
			ExternalID:        req.ExternalID,
			CallbackSecretRef: callbackSecretRef,
			Architecture:      string(req.Architecture),
			StorageClass:      req.StorageClass,
			SecretRef:         envSecretRef,
			PushSecretRef:     pushSecretName,
			AIB:               buildAIBSpec(&req, req.Manifest, req.ManifestFileName, needsUpload),
			Export:            buildExportSpec(&req),
			Flash:             flashSpec,
			BuildCachePVC:     buildCachePVCName,
			Workspace:         req.Workspace,
			SecureBuild:       req.SecureBuild,
			Reproducible:      req.Reproducible,
			TaskBundleRef:     taskBundleRef,
			RestoreSourcesRef: req.RestoreSourcesRef,
			TTL:               effectiveTTL,
		},
	}
	if err := k8sClient.Create(ctx, imageBuild); err != nil {
		spanError(span, err)
		cleanupInlineS3Secret(ctx, k8sClient, &req, namespace)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error creating ImageBuild: %v", err)})
		return
	}

	setBuildSecretOwnerRefs(ctx, k8sClient, namespace, imageBuild, envSecretRef, pushSecretName, flashSecretName, &req)
	if err := completeBuildCallbackInitialization(ctx, k8sClient, imageBuild, req.Callback); err != nil {
		if !errors.Is(err, errCallbackInitializationDeferred) {
			spanError(span, err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist callback configuration"})
			return
		}
		a.log.Info("callback initialization will be completed by reconciliation", "build", imageBuild.Name)
	}

	writeJSON(c, http.StatusAccepted, buildcontract.BuildResponse{
		ExternalID:   req.ExternalID,
		Notification: pendingNotification(req.Callback != nil),
		Name:         req.Name,
		Phase:        phasePending,
		Message:      "Build accepted",
		RequestedBy:  requestedBy,
		TraceID:      traceID,
	})
}

func (a *APIServer) listBuilds(c *gin.Context) {
	namespace := resolveNamespace()
	limit, offset := parsePagination(c)
	var allUsers bool
	switch c.DefaultQuery("all", "false") {
	case "true":
		allUsers = true
	case "false":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "all must be true or false"})
		return
	}

	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	ctx := c.Request.Context()
	list := &automotivev1alpha1.ImageBuildList{}
	if err := k8sClient.List(ctx, list, client.InNamespace(namespace)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("error listing builds: %v", err)})
		return
	}

	// A user lists their own builds unless they ask for everyone's. Filter
	// before paginating, so that other users' builds don't take up slots in a page.
	if !allUsers {
		requester := a.resolveRequester(c)
		list.Items = slices.DeleteFunc(list.Items, func(b automotivev1alpha1.ImageBuild) bool {
			return b.Annotations[labels.RequestedBy] != requester
		})
	}

	// Sort by creation time, newest first
	sort.Slice(list.Items, func(i, j int) bool {
		return list.Items[j].CreationTimestamp.Before(&list.Items[i].CreationTimestamp)
	})

	// Paginate before doing per-item work (external route lookup, etc.)
	page := applyPagination(list.Items, limit, offset)
	notificationSubjectUIDs := make([]types.UID, 0, len(page))
	for i := range page {
		if page[i].Spec.CallbackSecretRef != "" {
			notificationSubjectUIDs = append(notificationSubjectUIDs, page[i].UID)
		}
	}
	notificationStatuses, err := listNotificationStatuses(ctx, k8sClient, namespace, notificationSubjectUIDs)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "error loading build notifications"})
		return
	}

	// Resolve external route once for translating internal registry URLs
	externalRoute, _ := getExternalRegistryRoute(ctx, k8sClient, namespace)

	resp := make([]buildcontract.BuildListItem, 0, len(page))
	for _, b := range page {
		var startStr, compStr string
		if b.Status.StartTime != nil {
			startStr = b.Status.StartTime.Format(time.RFC3339)
		}
		if b.Status.CompletionTime != nil {
			compStr = b.Status.CompletionTime.Format(time.RFC3339)
		}

		var containerImage, diskImage string
		if buildProducedArtifacts(&b) {
			containerImage = b.Spec.GetContainerPush()
			diskImage = b.Spec.GetExportOCI()
		}
		if b.Status.TerminalResult != nil {
			containerImage, diskImage = storedArtifactURLs(&b)
		}
		containerImage, diskImage, lockfileArtifact := classifyBuildArtifactURLs(&b, containerImage, diskImage)
		if b.Spec.GetUseServiceAccountAuth() && externalRoute != "" {
			if containerImage != "" {
				containerImage = translateToExternalURL(containerImage, externalRoute)
			}
			if diskImage != "" {
				diskImage = translateToExternalURL(diskImage, externalRoute)
			}
			if lockfileArtifact != "" {
				lockfileArtifact = translateToExternalURL(lockfileArtifact, externalRoute)
			}
		}

		resp = append(resp, buildcontract.BuildListItem{
			ExternalID: b.Spec.ExternalID, Artifacts: storedArtifacts(&b), Flash: storedFlash(&b),
			Notification:     projectedNotification(notificationStatuses, b.UID, b.Spec.CallbackSecretRef != ""),
			Name:             b.Name,
			Phase:            b.Status.Phase,
			Message:          b.Status.Message,
			RequestedBy:      b.Annotations[labels.RequestedBy],
			CreatedAt:        b.CreationTimestamp.Format(time.RFC3339),
			StartTime:        startStr,
			CompletionTime:   compStr,
			ContainerImage:   containerImage,
			DiskImage:        diskImage,
			LockfileArtifact: lockfileArtifact,
		})
	}
	writeJSON(c, http.StatusOK, resp)
}

func (a *APIServer) getBuild(c *gin.Context, name string) {
	namespace := resolveNamespace()
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	ctx := c.Request.Context()
	build := &automotivev1alpha1.ImageBuild{}
	if err := getResourceOrFail(ctx, c, k8sClient, name, namespace, build, "build"); err != nil {
		return
	}
	notificationStatus, err := getNotificationStatus(ctx, k8sClient, namespace, build.UID, build.Spec.CallbackSecretRef != "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "error loading build notification"})
		return
	}

	// Preserve legacy URL display without treating requested URLs as token eligibility.
	containerImage, diskImage := storedArtifactURLs(build)
	if build.Status.TerminalResult == nil && len(build.Status.Artifacts) == 0 && buildProducedArtifacts(build) {
		containerImage = build.Spec.GetContainerPush()
		diskImage = build.Spec.GetExportOCI()
	}
	containerImage, diskImage, lockfileArtifact := classifyBuildArtifactURLs(build, containerImage, diskImage)
	var warning string

	if build.Spec.GetUseServiceAccountAuth() {
		externalRoute, err := getExternalRegistryRoute(ctx, k8sClient, namespace)
		if err != nil {
			a.log.Error(err, "failed to resolve external registry route, returning internal URLs", "build", name)
			warning = fmt.Sprintf("external registry route lookup failed: %v; returning internal URLs", err)
		} else if externalRoute != "" {
			if containerImage != "" {
				containerImage = translateToExternalURL(containerImage, externalRoute)
			}
			if diskImage != "" {
				diskImage = translateToExternalURL(diskImage, externalRoute)
			}
			if lockfileArtifact != "" {
				lockfileArtifact = translateToExternalURL(lockfileArtifact, externalRoute)
			}
		}
	}

	// For terminal builds, include Jumpstarter mapping so the CLI can show
	// manual flash guidance after successful or failed flash attempts.
	var jumpstarterInfo *buildcontract.JumpstarterInfo
	if isTerminalPhase(build.Status.Phase) {
		jumpstarterInfo = buildJumpstarterInfo(ctx, k8sClient, namespace, build, diskImage, containerImage)
	}

	var registryToken string
	if buildRegistryTokenEligible(build, a.resolveRequester(c)) {
		var tokenErr error
		tokenLifetime := a.resolveTokenLifetime(ctx, k8sClient, namespace)
		registryToken, _, tokenErr = a.mintRegistryToken(ctx, c, namespace, tokenLifetime)
		if tokenErr != nil {
			a.log.Error(tokenErr, "failed to mint registry token", "build", name)
			tokenWarning := fmt.Sprintf("failed to mint registry token: %v", tokenErr)
			if warning != "" {
				warning = warning + "; " + tokenWarning
			} else {
				warning = tokenWarning
			}
		}
	}

	writeJSON(c, http.StatusOK, buildcontract.BuildResponse{
		ExternalID: build.Spec.ExternalID, Artifacts: storedArtifacts(build), Flash: storedFlash(build),
		Cost:               build.Status.Cost,
		Notification:       notificationStatus,
		GitSource:          build.Spec.GetGitSource(),
		SourceCommit:       build.Status.SourceCommit,
		ArchitectureSource: build.Annotations[labels.ArchitectureSource],
		Name:               build.Name,
		Phase:              build.Status.Phase,
		Message:            build.Status.Message,
		RequestedBy:        build.Annotations[labels.RequestedBy],
		TraceID:            build.Annotations[automotivev1alpha1.AnnotationTraceID],
		StartTime: func() string {
			if build.Status.StartTime != nil {
				return build.Status.StartTime.Format(time.RFC3339)
			}
			return ""
		}(),
		CompletionTime: func() string {
			if build.Status.CompletionTime != nil {
				return build.Status.CompletionTime.Format(time.RFC3339)
			}
			return ""
		}(),
		ContainerImage:   containerImage,
		DiskImage:        diskImage,
		LockfileArtifact: lockfileArtifact,
		RegistryToken:    registryToken,
		Warning:          warning,
		ExpiresAt: func() string {
			if build.Status.ExpiresAt != nil {
				return build.Status.ExpiresAt.Format(time.RFC3339)
			}
			return ""
		}(),
		Jumpstarter: jumpstarterInfo,
		Parameters: &buildcontract.BuildParameters{
			Architecture:           build.Spec.Architecture,
			Distro:                 build.Spec.GetDistro(),
			Target:                 build.Spec.GetTarget(),
			Mode:                   build.Spec.GetMode(),
			ExportFormat:           build.Spec.GetExportFormat(),
			Compression:            build.Spec.GetCompression(),
			StorageClass:           build.Spec.StorageClass,
			AutomotiveImageBuilder: build.Spec.GetAIBImage(),
			BuilderImage:           build.Spec.GetBuilderImage(),
			ContainerRef:           build.Spec.GetContainerRef(),
			BuildDiskImage:         build.Spec.GetBuildDiskImage(),
			FlashEnabled:           build.Spec.IsFlashEnabled(),
			FlashLeaseDuration:     build.Spec.GetFlashLeaseDuration(),
			FlashLeaseName:         build.Spec.GetFlashLeaseName(),
			UseServiceAccountAuth:  build.Spec.GetUseServiceAccountAuth(),
		},
	})
}

// buildJumpstarterInfo describes how the build's flash was targeted, so the
// CLI can show manual flash guidance after a successful or failed attempt.
func buildJumpstarterInfo(
	ctx context.Context,
	k8sClient client.Client,
	namespace string,
	build *automotivev1alpha1.ImageBuild,
	diskImage, containerImage string,
) *buildcontract.JumpstarterInfo {
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: "config", Namespace: namespace}, operatorConfig); err != nil {
		return nil
	}
	if !operatorConfig.Status.JumpstarterAvailable {
		return nil
	}
	jumpstarterInfo := &buildcontract.JumpstarterInfo{Available: true}
	// Include lease ID if flash was executed
	if build.Status.LeaseID != "" {
		jumpstarterInfo.LeaseID = build.Status.LeaseID
	}
	// The build's own flash fields stand on their own: Jumpstarter may be
	// available without an OperatorConfig spec, detected from installed CRDs.
	// The target's mapping is only an optional source of defaults.
	exporterSelector, flashCmd := operatorConfig.Spec.Jumpstarter.ResolveFlashTarget(
		build.Spec.GetTarget(), build.Spec.GetFlashExporterSelector(), build.Spec.GetFlashCmd())
	jumpstarterInfo.ExporterName = build.Spec.GetFlashExporterName()
	jumpstarterInfo.ExporterSelector = exporterSelector
	// Replace placeholders in flash command using translated URLs
	imageURI := diskImage
	if imageURI == "" {
		imageURI = containerImage
	}
	if flashCmd != "" && imageURI != "" {
		flashCmd = strings.ReplaceAll(flashCmd, "{image_uri}", imageURI)
		flashCmd = strings.ReplaceAll(flashCmd, "{artifact_url}", imageURI)
	}
	jumpstarterInfo.FlashCmd = flashCmd
	return jumpstarterInfo
}

func (a *APIServer) handleGetOperatorConfig(c *gin.Context) {
	ctx := c.Request.Context()
	reqID, _ := c.Get("reqID")

	a.log.Info("getting operator config", "reqID", reqID)

	k8sClient, err := a.deps.getClientFromRequest(c)
	if err != nil {
		a.log.Error(err, "failed to get k8s client", "reqID", reqID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create Kubernetes client"})
		return
	}

	namespace := resolveNamespace()

	operatorConfig, err := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	if err != nil {
		if k8serrors.IsNotFound(err) {
			a.log.Info("OperatorConfig not found; returning defaults", "reqID", reqID, "namespace", namespace)
			c.JSON(http.StatusOK, buildcontract.OperatorConfigResponse{
				AutomotiveImageBuilder: automotivev1alpha1.DefaultAutomotiveImageBuilderImage,
			})
			return
		}
		a.log.Error(err, "failed to get OperatorConfig", "reqID", reqID, "namespace", namespace)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get operator configuration"})
		return
	}

	// Build the response with Jumpstarter target mappings (flash-specific, from CRD)
	response := buildcontract.OperatorConfigResponse{
		AutomotiveImageBuilder: operatorConfig.Spec.GetImages().GetAutomotiveImageBuilderImage(),
	}

	if operatorConfig.Spec.Jumpstarter != nil && len(operatorConfig.Spec.Jumpstarter.TargetMappings) > 0 {
		response.JumpstarterTargets = make(map[string]buildcontract.JumpstarterTarget)
		for target, mapping := range operatorConfig.Spec.Jumpstarter.TargetMappings {
			response.JumpstarterTargets[target] = buildcontract.JumpstarterTarget{
				Selector: mapping.Selector,
				FlashCmd: mapping.FlashCmd,
			}
		}
	}

	// Load build defaults from target-defaults ConfigMap
	targetDefaults, err := a.deps.loadTargetDefaults(ctx, k8sClient, namespace)
	if err != nil {
		if !k8serrors.IsNotFound(err) {
			a.log.Error(err, "failed to load target defaults ConfigMap", "reqID", reqID, "namespace", namespace)
		}
		// Non-fatal: continue without target defaults
	} else if len(targetDefaults) > 0 {
		response.TargetDefaults = targetDefaults
	}

	c.JSON(http.StatusOK, response)
}
