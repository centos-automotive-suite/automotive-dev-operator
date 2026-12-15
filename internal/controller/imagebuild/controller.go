// Package imagebuild provides the controller for managing ImageBuild custom resources.
package imagebuild

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/imagestream"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/registryutil"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/workspacemanifest"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/workspaceagent"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/workspaceagent/agentconn"
	"github.com/go-logr/logr"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/yaml"
)

var ibTracer = otel.Tracer("imagebuild-controller")

const (
	// Phase constants — aliases for readability; canonical values in api/v1alpha1
	phaseBuilding  = automotivev1alpha1.ImageBuildPhaseBuilding
	phaseCancelled = automotivev1alpha1.ImageBuildPhaseCancelled
	phaseCompleted = automotivev1alpha1.ImageBuildPhaseCompleted
	phaseFailed    = automotivev1alpha1.ImageBuildPhaseFailed
	phaseUploading = automotivev1alpha1.ImageBuildPhaseUploading

	// Tekton condition type for completion status
	conditionSucceeded = "Succeeded"

	maxK8sNameLength = 63
)

// digestPinnedRef matches an OCI reference with a sha256 digest.
var digestPinnedRef = regexp.MustCompile(`^.+@sha256:[a-fA-F0-9]{64}$`)

const (
	eventReasonBuildExpired     = "BuildExpired"
	eventReasonPhaseChanged     = "PhaseChanged"
	eventReasonPipelineRunReady = "PipelineRunReady"
	eventReasonUploadPodReady   = "UploadPodReady"
	eventReasonBuildCompleted   = "BuildCompleted"
	eventReasonBuildStarted     = "BuildStarted"
	eventReasonBuildRunning     = "BuildRunning"
	eventReasonBuildFailed      = "BuildFailed"
	eventReasonUploadStarted    = "UploadStarted"
	eventReasonDiskBuildStarted = "DiskBuildStarted"
	eventReasonDiskBuildRunning = "DiskBuildRunning"
	eventReasonDiskBuildFailed  = "DiskBuildFailed"
	eventReasonDiskBuildDone    = "DiskBuildCompleted"
)

var (
	isTerminalPhase   = automotivev1alpha1.IsTerminalBuildPhase
	errTerminalConfig = stderrors.New("terminal configuration error")
)

// safeDerivedName generates a Kubernetes-safe derived resource name by truncating
// the base name and appending a hash to preserve uniqueness. The final name will
// never exceed maxK8sNameLength (63 chars for DNS label names) characters.
func safeDerivedName(baseName, suffix string) string {
	maxBaseLength := maxK8sNameLength - len(suffix) - 9

	if maxBaseLength >= len(baseName) {
		return fmt.Sprintf("%s%s", baseName, suffix)
	}

	hash := sha256.Sum256([]byte(baseName))
	hexHash := fmt.Sprintf("%x", hash[:4]) // 8-char hex

	if maxBaseLength <= 0 {
		// suffix + hash overhead exceed the limit; use hex hash + suffix only
		name := hexHash + suffix
		if len(name) > maxK8sNameLength {
			name = name[:maxK8sNameLength]
		}
		return name
	}

	truncated := baseName[:maxBaseLength]
	return fmt.Sprintf("%s-%s%s", truncated, hexHash, suffix)
}

func getTraceID(imageBuild *automotivev1alpha1.ImageBuild) string {
	if imageBuild.Annotations != nil {
		return imageBuild.Annotations[automotivev1alpha1.AnnotationTraceID]
	}
	return ""
}

func buildLabels(imageBuild *automotivev1alpha1.ImageBuild, taskType string) map[string]string {
	labels := map[string]string{
		tektonv1.ManagedByLabelKey:             "automotive-dev-operator",
		automotivev1alpha1.LabelImageBuildName: imageBuild.Name,
		automotivev1alpha1.LabelDistro:         controllerutils.SanitizeLabelValue(imageBuild.Spec.GetDistro()),
		automotivev1alpha1.LabelArchitecture:   controllerutils.SanitizeLabelValue(imageBuild.Spec.Architecture),
		automotivev1alpha1.LabelTarget:         controllerutils.SanitizeLabelValue(imageBuild.Spec.GetTarget()),
		automotivev1alpha1.LabelBuildMode:      controllerutils.SanitizeLabelValue(imageBuild.Spec.GetMode()),
	}
	if traceID := getTraceID(imageBuild); traceID != "" {
		labels[automotivev1alpha1.LabelTraceID] = traceID
	}
	if taskType != "" {
		labels[automotivev1alpha1.LabelTaskType] = taskType
	}
	return labels
}

func ensureTraceID(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) string {
	if id := getTraceID(imageBuild); id != "" {
		return id
	}
	if imageBuild.Annotations == nil {
		imageBuild.Annotations = map[string]string{}
	}

	// Use the OTel trace ID from the active span when tracing is enabled.
	// When tracing is disabled (noop provider), generate a random trace ID
	// in the same 32-hex-char format so log correlation always works and
	// the value matches OTel conventions if tracing is enabled later.
	sc := trace.SpanFromContext(ctx).SpanContext()
	var id string
	if sc.TraceID().IsValid() {
		id = sc.TraceID().String()
	} else {
		id = generateTraceID()
	}

	imageBuild.Annotations[automotivev1alpha1.AnnotationTraceID] = id
	return id
}

func generateTraceID() string {
	var tid trace.TraceID
	_, _ = rand.Read(tid[:])
	return tid.String()
}

func (r *ImageBuildReconciler) buildLogger(imageBuild *automotivev1alpha1.ImageBuild) logr.Logger {
	log := r.Log.WithValues("imagebuild", types.NamespacedName{Name: imageBuild.Name, Namespace: imageBuild.Namespace})
	if traceID := getTraceID(imageBuild); traceID != "" {
		log = log.WithValues("traceID", traceID)
	}
	return log
}

// ImageBuildReconciler reconciles a ImageBuild object
//
//nolint:revive // Name follows Kubebuilder convention for reconcilers
type ImageBuildReconciler struct {
	client.Client
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Log       logr.Logger
	Recorder  events.EventRecorder
	// AgentImage holds the workspace agent the upload pod runs: the
	// operator's own image, so the agent matches the build API.
	AgentImage      string
	verifiedBundles sync.Map
	// hydrating tracks in-flight background workspace hydrations keyed by
	// "namespace/name" so the long-running copy does not block a reconcile
	// worker. Values are *hydrateJob.
	hydrating sync.Map
	// hydrateFunc performs the copy; overridable in tests. nil means the
	// default buildapi.HydrateWorkspaceForImageBuild.
	hydrateFunc hydrateFunc
}

// hydrateFunc copies a build's workspace add_files onto its upload pod.
type hydrateFunc func(context.Context, client.Client, *automotivev1alpha1.ImageBuild) error

// hydrateJob is the state of a background hydration. err is written once, before
// done is set, so a reader that observes done==true also observes err.
type hydrateJob struct {
	done atomic.Bool
	err  error
}

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=workspaces,verbs=get;update
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagebuilds,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagebuilds/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagebuilds/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;create
// +kubebuilder:rbac:groups="",namespace=system,resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=persistentvolumes,verbs=get
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get
// +kubebuilder:rbac:groups="",namespace=system,resources=secrets,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=serviceaccounts/token,resourceNames=ado-registry-pull,verbs=create
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=get;create;update;delete
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreamtags,verbs=delete
// +kubebuilder:rbac:groups=tekton.dev,namespace=system,resources=tasks;pipelines;pipelineruns;taskruns,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=pods,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=pods/log,verbs=get
// The upload pod's fixed non-root UID is outside restricted-v2's range, and a
// pod may use any SCC its creator may.
// +kubebuilder:rbac:groups=security.openshift.io,namespace=system,resources=securitycontextconstraints,resourceNames=nonroot-v2,verbs=use
// +kubebuilder:rbac:groups="",namespace=system,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=get
// +kubebuilder:rbac:groups=route.openshift.io,namespace=system,resources=routes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,namespace=system,resources=events,verbs=create;patch

// Reconcile handles ImageBuild reconciliation and manages the build lifecycle
func (r *ImageBuildReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.Reconcile",
		trace.WithAttributes(
			attribute.String("imagebuild.name", req.Name),
			attribute.String("imagebuild.namespace", req.Namespace),
		),
	)
	defer controllerutils.EndSpanWithError(span, &err)

	log := r.Log.WithValues("imagebuild", req.NamespacedName)

	imageBuild := &automotivev1alpha1.ImageBuild{}
	if err := r.Get(ctx, req.NamespacedName, imageBuild); err != nil {
		if errors.IsNotFound(err) {
			// Drop any background hydration state for a deleted build.
			r.hydrating.Delete(req.Namespace + "/" + req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if getTraceID(imageBuild) == "" {
		ensureTraceID(ctx, imageBuild)
		if err := r.Update(ctx, imageBuild); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to set trace-id annotation: %w", err)
		}
	}
	log = log.WithValues("traceID", getTraceID(imageBuild))

	span.SetAttributes(
		attribute.String("imagebuild.phase", imageBuild.Status.Phase),
	)
	initializationResult, initializing, initializationErr := r.reconcileCallbackInitialization(ctx, imageBuild)
	if initializing || initializationErr != nil {
		return initializationResult, initializationErr
	}

	if imageBuild.Annotations[terminal.CancellationAnnotation] == "true" && !isTerminalPhase(imageBuild.Status.Phase) {
		return r.handleCancellation(ctx, imageBuild)
	}

	expiryResult, expired, expiryErr := r.checkExpiry(ctx, imageBuild)
	if expired || expiryErr != nil {
		return expiryResult, expiryErr
	}

	var phaseResult ctrl.Result
	var phaseErr error
	switch imageBuild.Status.Phase {
	case "", "Pending":
		phaseResult, phaseErr = r.handleInitialState(ctx, imageBuild)
	case phaseUploading:
		phaseResult, phaseErr = r.handleUploadingState(ctx, imageBuild)
	case phaseBuilding:
		phaseResult, phaseErr = r.handleBuildingState(ctx, imageBuild)
	case phaseCompleted:
		phaseResult = r.handleCompletedState(ctx, imageBuild)
	case automotivev1alpha1.ImageBuildPhaseExpired:
		phaseResult = r.handleExpiredState(ctx, imageBuild)
	case phaseCancelled, phaseFailed:
		if shutdownErr := r.shutdownUploadPod(ctx, imageBuild); shutdownErr != nil {
			log.Error(shutdownErr, "Failed to shutdown upload pod, will retry")
			phaseResult = ctrl.Result{RequeueAfter: secretCleanupRequeue}
		} else if cleanupErr := r.cleanupTransientSecrets(ctx, imageBuild, r.Log); cleanupErr != nil {
			log.Error(cleanupErr, "Failed to cleanup transient secrets, will retry")
			phaseResult = ctrl.Result{RequeueAfter: secretCleanupRequeue}
		} else if wait, cleanupErr := r.cleanupWorkspaceBuild(ctx, imageBuild); cleanupErr != nil {
			log.Error(cleanupErr, "Failed to clean up the workspace build, will retry")
			phaseResult = ctrl.Result{RequeueAfter: secretCleanupRequeue}
		} else {
			phaseResult = ctrl.Result{RequeueAfter: wait}
		}
	default:
		log.Info("Unknown phase", "phase", imageBuild.Status.Phase)
	}
	if traceID := getTraceID(imageBuild); traceID != "" {
		span.SetAttributes(attribute.String("imagebuild.trace_id", traceID))
	}

	if phaseErr != nil {
		if stderrors.Is(phaseErr, errTerminalResultsPending) {
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		if stderrors.Is(phaseErr, errBuildCacheUnbound) {
			return r.waitForBuildCache(ctx, imageBuild, phaseErr)
		}
		return phaseResult, phaseErr
	}

	if expiryResult.RequeueAfter > 0 &&
		(phaseResult.RequeueAfter == 0 || expiryResult.RequeueAfter < phaseResult.RequeueAfter) {
		phaseResult.RequeueAfter = expiryResult.RequeueAfter
	}
	return phaseResult, nil
}

// ensureImageStreamOwnerRef adds a non-controller owner reference from the
// ImageBuild to the ImageStream used by the internal registry, so that the
// ImageStream is garbage collected when all owning ImageBuilds are deleted.
func (r *ImageBuildReconciler) ensureImageStreamOwnerRef(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) error {
	if !imageBuild.Spec.GetUseServiceAccountAuth() {
		return nil
	}

	streamName := extractImageStreamName(imageBuild)
	if streamName == "" {
		return nil
	}

	log := r.buildLogger(imageBuild)

	is := &unstructured.Unstructured{}
	is.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   "image.openshift.io",
		Version: "v1",
		Kind:    "ImageStream",
	})

	if err := r.Get(ctx, types.NamespacedName{
		Name:      streamName,
		Namespace: imageBuild.Namespace,
	}, is); err != nil {
		if errors.IsNotFound(err) || meta.IsNoMatchError(err) {
			log.Info("ImageStream not found, skipping owner ref", "imageStream", streamName)
			return nil
		}
		return fmt.Errorf("failed to get ImageStream %s: %w", streamName, err)
	}

	existingCount := len(is.GetOwnerReferences())

	if err := controllerutil.SetOwnerReference(imageBuild, is, r.Scheme); err != nil {
		return fmt.Errorf("failed to set owner reference on ImageStream %s: %w", streamName, err)
	}

	// Skip the Update if SetOwnerReference didn't add a new entry
	if len(is.GetOwnerReferences()) == existingCount {
		return nil
	}

	if err := r.Update(ctx, is); err != nil {
		return fmt.Errorf("failed to update ImageStream %s with owner reference: %w", streamName, err)
	}

	log.Info("Set owner reference on ImageStream", "imageStream", streamName)
	return nil
}

// extractInternalImageStreamTags returns ImageStreamTag names ("name:tag") for
// any internal registry URLs in the ImageBuild's export configuration.
func extractInternalImageStreamTags(imageBuild *automotivev1alpha1.ImageBuild) []string {
	prefix := tasks.DefaultInternalRegistryURL + "/"
	refs := []string{imageBuild.Spec.GetContainerPush(), imageBuild.Spec.GetExportOCI()}
	tags := make([]string, 0, len(refs))
	for _, ref := range refs {
		after, ok := strings.CutPrefix(ref, prefix)
		if !ok {
			continue
		}
		parts := strings.SplitN(after, "/", 2)
		if len(parts) < 2 || parts[1] == "" {
			continue
		}
		ist := parts[1]
		if !strings.Contains(ist, ":") {
			ist += ":latest"
		}
		tags = append(tags, ist)
	}
	return tags
}

func extractImageStreamName(imageBuild *automotivev1alpha1.ImageBuild) string {
	tags := extractInternalImageStreamTags(imageBuild)
	if len(tags) == 0 {
		return ""
	}
	name, _, _ := strings.Cut(tags[0], ":")
	return name
}

func validateSecureExport(imageBuild *automotivev1alpha1.ImageBuild) error {
	if !imageBuild.Spec.SecureBuild {
		return nil
	}
	internalRegistry := tasks.DefaultInternalRegistryURL + "/"
	if imageBuild.Spec.GetUseServiceAccountAuth() ||
		strings.HasPrefix(imageBuild.Spec.GetContainerPush(), internalRegistry) ||
		strings.HasPrefix(imageBuild.Spec.GetExportOCI(), internalRegistry) {
		return fmt.Errorf("secure builds cannot use the internal registry because required OCI referrers are unsupported")
	}
	return nil
}

func validateSecureRegistryRoute(imageBuild *automotivev1alpha1.ImageBuild, route string) error {
	if !imageBuild.Spec.SecureBuild || route == "" {
		return nil
	}
	routePrefix := strings.TrimSuffix(route, "/") + "/"
	if strings.HasPrefix(imageBuild.Spec.GetContainerPush(), routePrefix) ||
		strings.HasPrefix(imageBuild.Spec.GetExportOCI(), routePrefix) {
		return fmt.Errorf("secure builds cannot use cluster registry route %q because required OCI referrers are unsupported", route)
	}
	return nil
}

func (r *ImageBuildReconciler) handleInitialState(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.HandleInitialState")
	defer controllerutils.EndSpanWithError(span, &err)

	log := r.buildLogger(imageBuild)
	if validationErr := validateSecureExport(imageBuild); validationErr != nil {
		if err := r.updateStatus(ctx, imageBuild, phaseFailed, validationErr.Error()); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	if err := r.ensureImageStreamOwnerRef(ctx, imageBuild); err != nil {
		return ctrl.Result{}, err
	}

	if imageBuild.Spec.GetGitSource() != nil && imageBuild.Status.SourceCommit == "" {
		return r.prepareGitSource(ctx, imageBuild)
	}

	if imageBuild.Spec.GetInputFilesServer() {
		if err := r.createUploadPod(ctx, imageBuild); err != nil {
			if failed, statusErr := r.failOnTerminalConfig(ctx, imageBuild, err); failed {
				return ctrl.Result{}, statusErr
			}
			return ctrl.Result{}, fmt.Errorf("failed to create upload server: %w", err)
		}
		if err := r.updateStatus(ctx, imageBuild, phaseUploading, "Waiting for file uploads"); err != nil {
			log.Error(err, "Failed to update status to Uploading")
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	if err := r.updateStatus(ctx, imageBuild, phaseBuilding, "Build started"); err != nil {
		log.Error(err, "Failed to update status to Building")
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *ImageBuildReconciler) handleUploadingState(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.HandleUploadingState")
	defer controllerutils.EndSpanWithError(span, &err)

	log := r.buildLogger(imageBuild)

	// Fail the build if uploads have not completed within the configured timeout
	uploadTimeout := 30 * time.Minute // default
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err == nil {
		if operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.UploadTimeoutMinutes > 0 {
			uploadTimeout = time.Duration(operatorConfig.Spec.OSBuilds.UploadTimeoutMinutes) * time.Minute
		}
	}
	if time.Since(imageBuild.CreationTimestamp.Time) > uploadTimeout {
		log.Info("Upload timed out", "age", time.Since(imageBuild.CreationTimestamp.Time), "timeout", uploadTimeout)
		cleanupErr := r.cleanupTransientSecrets(ctx, imageBuild, r.Log)
		if err := r.shutdownUploadPod(ctx, imageBuild); err != nil {
			log.Error(err, "Failed to shutdown upload pod during timeout cleanup")
		}
		timeoutMinutes := int(uploadTimeout.Minutes())
		if err := r.updateStatus(ctx, imageBuild, phaseFailed,
			fmt.Sprintf("Upload timed out: file uploads were not completed within %d minutes", timeoutMinutes)); err != nil {
			log.Error(err, "Failed to update status to Failed")
			return ctrl.Result{}, err
		}
		if cleanupErr != nil {
			return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
		}
		return ctrl.Result{}, nil
	}

	hydrated, hydrateErr := r.ensureWorkspaceHydrate(ctx, imageBuild)
	if hydrateErr != nil {
		return r.handleWorkspaceHydrateError(ctx, imageBuild, hydrateErr)
	}
	if !hydrated {
		// Copy is running in the background; poll without blocking the worker.
		return ctrl.Result{RequeueAfter: workspaceHydratePoll}, nil
	}

	var uploadsComplete bool
	if workspacemanifest.ShouldSelfCompleteUploads(imageBuild.Annotations) {
		patched := imageBuild.DeepCopy()
		if patched.Annotations == nil {
			patched.Annotations = map[string]string{}
		}
		patched.Annotations[labels.UploadsComplete] = labels.ValueTrue
		if err := r.Patch(ctx, patched, client.MergeFrom(imageBuild)); err != nil {
			return ctrl.Result{}, fmt.Errorf("mark uploads complete after workspace hydrate: %w", err)
		}
		imageBuild.Annotations = patched.Annotations
		uploadsComplete = true
	} else {
		uploadsComplete = imageBuild.Annotations != nil &&
			imageBuild.Annotations[labels.UploadsComplete] == labels.ValueTrue
	}

	if !uploadsComplete {
		return ctrl.Result{RequeueAfter: time.Second * 10}, nil
	}

	if err := r.shutdownUploadPod(ctx, imageBuild); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to shutdown upload server: %w", err)
	}

	if err := r.updateStatus(ctx, imageBuild, phaseBuilding, "Build started"); err != nil {
		log.Error(err, "Failed to update status to Building")
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

const (
	maxWorkspaceHydrateAttempts = 6
	workspaceHydrateRetry       = 5 * time.Second
	workspaceHydrateTimeout     = 2 * time.Minute
	// workspaceHydratePoll is how often the reconciler re-checks a background
	// hydration that is still running.
	workspaceHydratePoll = 3 * time.Second
)

func (r *ImageBuildReconciler) handleWorkspaceHydrateError(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	err error,
) (ctrl.Result, error) {
	log := r.buildLogger(imageBuild)
	if stderrors.Is(err, buildapi.ErrUploadPodNotReady) {
		if imageBuild.Status.Message != "Waiting for upload pod" {
			if statusErr := r.updateStatus(ctx, imageBuild, phaseUploading, "Waiting for upload pod"); statusErr != nil {
				log.Error(statusErr, "Failed to update status while waiting for upload pod")
			}
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}

	attempts := hydrateAttemptCount(imageBuild)
	if !buildapi.IsPermanentHydrateError(err) && attempts < maxWorkspaceHydrateAttempts {
		if bumpErr := r.bumpHydrateAttempts(ctx, imageBuild, attempts+1); bumpErr != nil {
			return ctrl.Result{}, bumpErr
		}
		msg := fmt.Sprintf("Retrying workspace file copy (%d/%d): %v", attempts+1, maxWorkspaceHydrateAttempts, err)
		if statusErr := r.updateStatus(ctx, imageBuild, phaseUploading, msg); statusErr != nil {
			log.Error(statusErr, "Failed to update status while retrying workspace hydrate")
		}
		return ctrl.Result{RequeueAfter: workspaceHydrateRetry}, nil
	}

	log.Error(err, "Failed to hydrate workspace files into upload pod")
	if shutdownErr := r.shutdownUploadPod(ctx, imageBuild); shutdownErr != nil {
		log.Error(shutdownErr, "Failed to shutdown upload pod after hydrate failure")
	}
	if statusErr := r.updateStatus(ctx, imageBuild, phaseFailed,
		fmt.Sprintf("Workspace file hydrate failed: %v", err)); statusErr != nil {
		log.Error(statusErr, "Failed to update status to Failed")
		return ctrl.Result{}, statusErr
	}
	return ctrl.Result{}, nil
}

func hydrateAttemptCount(imageBuild *automotivev1alpha1.ImageBuild) int {
	if imageBuild.Annotations == nil {
		return 0
	}
	n, err := strconv.Atoi(imageBuild.Annotations[labels.WorkspaceHydrateAttempts])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (r *ImageBuildReconciler) bumpHydrateAttempts(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	n int,
) error {
	patched := imageBuild.DeepCopy()
	if patched.Annotations == nil {
		patched.Annotations = map[string]string{}
	}
	patched.Annotations[labels.WorkspaceHydrateAttempts] = strconv.Itoa(n)
	if err := r.Patch(ctx, patched, client.MergeFrom(imageBuild)); err != nil {
		return fmt.Errorf("record workspace hydrate attempt: %w", err)
	}
	imageBuild.Annotations = patched.Annotations
	return nil
}

// ensureWorkspaceHydrate drives workspace hydration off the reconcile worker.
// The copy runs in a background goroutine keyed by build name; the reconciler
// polls its result instead of blocking. It returns:
//
//   - (true, nil)  hydration is complete or not needed; proceed.
//   - (false, nil) a copy is running (or was just started); requeue and poll.
//   - (false, err) a copy finished with err for handleWorkspaceHydrateError to
//     classify as transient (retry) or permanent (fail).
func (r *ImageBuildReconciler) ensureWorkspaceHydrate(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (bool, error) {
	if imageBuild.Annotations == nil || imageBuild.Annotations[labels.WorkspaceHydrate] == "" {
		return true, nil
	}
	if imageBuild.Annotations[labels.WorkspaceHydrateDone] == labels.ValueTrue {
		return true, nil
	}

	key := imageBuild.Namespace + "/" + imageBuild.Name
	if v, ok := r.hydrating.Load(key); ok {
		job := v.(*hydrateJob)
		if !job.done.Load() {
			return false, nil // copy still running
		}
		r.hydrating.Delete(key)
		if job.err != nil {
			return false, job.err
		}
		if err := r.markWorkspaceHydrateDone(ctx, imageBuild); err != nil {
			return false, err
		}
		return true, nil
	}

	// No job yet. Defer until the destination pod is Running so we do not spawn
	// goroutines that would immediately fail with ErrUploadPodNotReady.
	ready, err := buildapi.UploadPodReady(ctx, r.Client, imageBuild.Namespace, imageBuild.Name)
	if err != nil {
		return false, err
	}
	if !ready {
		return false, buildapi.ErrUploadPodNotReady
	}

	job := &hydrateJob{}
	r.hydrating.Store(key, job)
	// The reconcile ctx is cancelled when Reconcile returns, so the copy uses
	// its own timeout-bounded context. Hydration copies every file in one
	// upload, which the upload pod applies all or none of, so an interrupted
	// or restarted copy starts over safely.
	ib := imageBuild.DeepCopy()
	fn := r.workspaceHydrateFunc()
	go func() {
		hydrateCtx, cancel := context.WithTimeout(context.Background(), workspaceHydrateTimeout)
		defer cancel()
		job.err = fn(hydrateCtx, r.Client, ib)
		job.done.Store(true)
	}()
	return false, nil
}

func (r *ImageBuildReconciler) workspaceHydrateFunc() hydrateFunc {
	if r.hydrateFunc != nil {
		return r.hydrateFunc
	}
	// The agent's token is a Secret, which the cache doesn't hold.
	agentReader := r.APIReader
	if agentReader == nil {
		agentReader = r.Client
	}
	return func(ctx context.Context, kube client.Client, build *automotivev1alpha1.ImageBuild) error {
		return buildapi.HydrateWorkspaceForImageBuild(ctx, kube, agentReader, build)
	}
}

func (r *ImageBuildReconciler) markWorkspaceHydrateDone(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) error {
	patched := imageBuild.DeepCopy()
	if patched.Annotations == nil {
		patched.Annotations = map[string]string{}
	}
	patched.Annotations[labels.WorkspaceHydrateDone] = labels.ValueTrue
	if err := r.Patch(ctx, patched, client.MergeFrom(imageBuild)); err != nil {
		return fmt.Errorf("mark workspace hydrate done: %w", err)
	}
	imageBuild.Annotations = patched.Annotations
	return nil
}

func (r *ImageBuildReconciler) handleBuildingState(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.HandleBuildingState")
	defer controllerutils.EndSpanWithError(span, &err)
	log := r.buildLogger(imageBuild)

	if imageBuild.Status.PipelineRunName != "" {
		return r.checkBuildProgress(ctx, imageBuild)
	}

	// Look for existing PipelineRuns for this ImageBuild
	pipelineRunList := &tektonv1.PipelineRunList{}
	if err := r.List(ctx, pipelineRunList,
		client.InNamespace(imageBuild.Namespace),
		client.MatchingLabels{
			"automotive.sdv.cloud.redhat.com/imagebuild-name": imageBuild.Name,
		}); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to list existing pipeline runs: %w", err)
	}

	for _, pr := range pipelineRunList.Items {
		if pr.DeletionTimestamp == nil {
			log.Info("Found existing PipelineRun for this ImageBuild", "pipelineRun", pr.Name)

			latestImageBuild := &automotivev1alpha1.ImageBuild{}
			if err := r.Get(ctx, types.NamespacedName{
				Name:      imageBuild.Name,
				Namespace: imageBuild.Namespace,
			}, latestImageBuild); err != nil {
				log.Error(err, "Failed to get latest ImageBuild")
				return ctrl.Result{}, err
			}

			// Only update status if PipelineRunName is not already set
			if latestImageBuild.Status.PipelineRunName != pr.Name {
				latestImageBuild.Status.PipelineRunName = pr.Name
				if err := r.Status().Update(ctx, latestImageBuild); err != nil {
					log.Error(err, "Failed to update ImageBuild with PipelineRun name")
					return ctrl.Result{}, err
				}
			}

			// Update local imageBuild and immediately check build progress
			imageBuild.Status.PipelineRunName = pr.Name
			return r.checkBuildProgress(ctx, imageBuild)
		}
	}

	return r.startNewBuild(ctx, imageBuild)
}

// checkExpiry returns (result, expired, error). Caller should return immediately if expired.
func (r *ImageBuildReconciler) checkExpiry(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (ctrl.Result, bool, error) {
	log := r.buildLogger(imageBuild)

	if imageBuild.Status.Phase == automotivev1alpha1.ImageBuildPhaseExpired {
		return ctrl.Result{}, false, nil
	}

	if imageBuild.Annotations[automotivev1alpha1.NoExpireAnnotation] == "true" ||
		imageBuild.Spec.Workspace != "" {
		if err := r.updateExpiresAt(ctx, imageBuild, nil); err != nil {
			return ctrl.Result{}, false, err
		}
		return ctrl.Result{}, false, nil
	}

	ttl, err := r.resolveEffectiveTTL(ctx, imageBuild)
	if err != nil {
		log.Error(err, "Failed to resolve TTL, skipping expiry check")
		r.emitEventf(imageBuild, corev1.EventTypeWarning, "InvalidTTL",
			"Failed to resolve TTL, expiry disabled for this build: %v", err)
		return ctrl.Result{}, false, nil
	}
	if ttl == 0 {
		if err := r.updateExpiresAt(ctx, imageBuild, nil); err != nil {
			return ctrl.Result{}, false, err
		}
		return ctrl.Result{}, false, nil
	}

	if imageBuild.Status.CompletionTime == nil {
		return ctrl.Result{}, false, nil
	}
	anchor := imageBuild.Status.CompletionTime.Time

	expiresAt := anchor.Add(ttl)
	remaining := time.Until(expiresAt)

	if err := r.updateExpiresAt(ctx, imageBuild, &expiresAt); err != nil {
		return ctrl.Result{}, false, err
	}

	if remaining > 0 {
		log.Info("Build not yet expired", "expiresAt", expiresAt, "remaining", remaining.Truncate(time.Second))
		return ctrl.Result{RequeueAfter: remaining}, false, nil
	}

	log.Info("Build expired, transitioning to Expired phase", "ttl", ttl, "anchor", anchor,
		"previousPhase", imageBuild.Status.Phase)
	r.emitEventf(imageBuild, corev1.EventTypeNormal, eventReasonBuildExpired,
		"Build expired after %s, cleaning up resources", ttl)

	if err := r.updateStatus(ctx, imageBuild, automotivev1alpha1.ImageBuildPhaseExpired,
		fmt.Sprintf("Build expired after %s", ttl)); err != nil {
		return ctrl.Result{}, false, fmt.Errorf("failed to transition expired build: %w", err)
	}
	return ctrl.Result{}, true, nil
}

// resolveEffectiveTTL returns 0 if expiry is disabled.
func (r *ImageBuildReconciler) resolveEffectiveTTL(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (time.Duration, error) {
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, types.NamespacedName{
		Name: "config", Namespace: controllerutils.OperatorNamespace(),
	}, operatorConfig); err != nil && !errors.IsNotFound(err) {
		return 0, fmt.Errorf("failed to load OperatorConfig: %w", err)
	}
	return controllerutils.ResolveBuildTTL(imageBuild.Spec.GetTTL(), operatorConfig.Spec.OSBuilds)
}

// updateExpiresAt sets or clears status.ExpiresAt. Pass nil to clear.
func (r *ImageBuildReconciler) updateExpiresAt(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	expiresAt *time.Time,
) error {
	desired, needsUpdate := controllerutils.ComputeExpiresAt(imageBuild.Status.ExpiresAt, expiresAt)
	if !needsUpdate {
		return nil
	}
	fresh := &automotivev1alpha1.ImageBuild{}
	if err := r.Get(ctx, types.NamespacedName{
		Name: imageBuild.Name, Namespace: imageBuild.Namespace,
	}, fresh); err != nil {
		return err
	}
	fresh.Status.ExpiresAt = desired
	return r.Status().Update(ctx, fresh)
}

// secretCleanupRequeue is the interval for retrying the deletion of transient
// secrets and of a workspace build's run and PVCs in terminal state handlers.
const secretCleanupRequeue = 30 * time.Second

func (r *ImageBuildReconciler) handleCompletedState(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) ctrl.Result {
	if err := r.cleanupTransientSecrets(ctx, imageBuild, r.Log); err != nil {
		return ctrl.Result{RequeueAfter: secretCleanupRequeue}
	}
	wait, err := r.cleanupWorkspaceBuild(ctx, imageBuild)
	if err != nil {
		r.buildLogger(imageBuild).Error(err, "Failed to clean up the workspace build, will retry")
		return ctrl.Result{RequeueAfter: secretCleanupRequeue}
	}
	return ctrl.Result{RequeueAfter: wait}
}

// finishedRunGrace is how long a finished workspace build keeps its
// PipelineRun. Deleting the run deletes its task pods, and a client following
// the build's logs reads the last tasks' output from them.
const finishedRunGrace = 5 * time.Minute

// cleanupWorkspaceBuild deletes what held a finished workspace build's files,
// finishedRunGrace after it finished: its PipelineRun, whose task pods keep
// the run's PVC in use until they are gone, and the PVCs labelled with its
// name, its uploads' and its run's. Other builds keep theirs until they
// expire, but workspace builds never do. The build's logs go with the task
// pods. The workspace's build-cache PVC carries no build's name, so it stays.
// It returns how long until the cleanup is due.
func (r *ImageBuildReconciler) cleanupWorkspaceBuild(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) (time.Duration, error) {
	if imageBuild.Spec.Workspace == "" {
		return 0, nil
	}
	if wait := finishedRunGrace - time.Since(imageBuild.Status.CompletionTime.Time); wait > 0 {
		return wait, nil
	}
	if name := imageBuild.Status.PipelineRunName; name != "" {
		run := &tektonv1.PipelineRun{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: imageBuild.Namespace}}
		if err := r.Delete(ctx, run); err != nil && !errors.IsNotFound(err) {
			return 0, fmt.Errorf("deleting PipelineRun %s: %w", name, err)
		}
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(ctx, claims, client.InNamespace(imageBuild.Namespace),
		client.MatchingLabels{automotivev1alpha1.LabelImageBuildName: imageBuild.Name}); err != nil {
		return 0, fmt.Errorf("listing the build's PVCs: %w", err)
	}
	for i := range claims.Items {
		if err := r.Delete(ctx, &claims.Items[i]); err != nil && !errors.IsNotFound(err) {
			return 0, fmt.Errorf("deleting PVC %s: %w", claims.Items[i].Name, err)
		}
	}
	return 0, nil
}

func (r *ImageBuildReconciler) handleExpiredState(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) ctrl.Result {
	log := r.buildLogger(imageBuild)

	var retryNeeded bool
	deleteObj := func(obj client.Object, kind string) {
		if err := r.Delete(ctx, obj); err != nil {
			if !errors.IsNotFound(err) {
				log.Error(err, "Failed to delete "+kind, "name", obj.GetName())
				retryNeeded = true
			}
		} else {
			log.Info("Deleted "+kind, "name", obj.GetName())
		}
	}

	ns := imageBuild.Namespace

	if err := r.shutdownUploadPod(ctx, imageBuild); err != nil {
		log.Error(err, "Failed to shutdown upload pod")
		retryNeeded = true
	}

	if name := imageBuild.Status.PipelineRunName; name != "" {
		deleteObj(&tektonv1.PipelineRun{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}, "PipelineRun")
	}
	if name := imageBuild.Status.SourceTaskRunName; name != "" {
		deleteObj(&tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}, "source TaskRun")
	}
	if imageBuild.Spec.GetGitSource() != nil {
		name := safeDerivedName(imageBuild.Name, "-source-discovery")
		if name != imageBuild.Status.SourceTaskRunName {
			deleteObj(&tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}, "source discovery TaskRun")
		}
	}
	if name := imageBuild.Status.PVCName; name != "" {
		deleteObj(&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}, "PVC")
	}

	cmName := safeDerivedName(imageBuild.Name, "-manifest")
	deleteObj(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: cmName, Namespace: ns}}, "manifest ConfigMap")

	if r.deleteExpiredImageStreams(ctx, imageBuild, log) {
		retryNeeded = true
	}

	if err := r.cleanupTransientSecrets(ctx, imageBuild, log); err != nil {
		retryNeeded = true
	}

	if retryNeeded {
		log.Info("Some expired resources could not be cleaned up, will retry",
			"requeueAfter", secretCleanupRequeue)
		return ctrl.Result{RequeueAfter: secretCleanupRequeue}
	}
	return ctrl.Result{}
}

func (r *ImageBuildReconciler) deleteExpiredImageStreams(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	log logr.Logger,
) bool {
	// Other builds may push to the same stream, so remove only this build's tags.
	var streams []string
	tagsByStream := map[string][]string{}
	for _, ref := range extractInternalImageStreamTags(imageBuild) {
		name, tag, _ := strings.Cut(ref, ":")
		if name == "" {
			continue
		}
		if _, ok := tagsByStream[name]; !ok {
			streams = append(streams, name)
		}
		tagsByStream[name] = append(tagsByStream[name], tag)
	}

	var failed bool
	owner := imageBuild.Annotations[labels.RequestedBy]
	for _, name := range streams {
		err := imagestream.RemoveTags(ctx, r.Client, imageBuild.Namespace, name, owner, tagsByStream[name])
		switch {
		case err == nil:
			log.Info("Removed build's tags from ImageStream", "name", name, "tags", tagsByStream[name])
		case stderrors.Is(err, imagestream.ErrNotOwned):
			// Retrying would not change the owner.
			log.Info("Skipping ImageStream owned by another user", "name", name)
		default:
			log.Error(err, "Failed to clean up ImageStream", "name", name)
			failed = true
		}
	}
	return failed
}

// skippedFlashMessage explains why a requested flash did not run. A pipeline
// from before named-exporter support ignores flash-exporter-name and skips
// its flash task on an empty selector; otherwise the pipeline was changed.
func skippedFlashMessage(imageBuild *automotivev1alpha1.ImageBuild) string {
	if imageBuild.Spec.GetFlashExporterName() != "" {
		return "Flash was requested but its task did not run: the build's pipeline does not support a named exporter. " +
			"Use a task bundle from this operator release, or flash by exporter selector instead"
	}
	return "Flash was requested but its task did not run: the build's pipeline skipped the flash-image task"
}

// failSkippedFlash fails a build whose flash was requested but never ran, so
// a successful pipeline alone never reports a build and flash as completed.
// The flash is recorded as failed, which counts it in the flash metrics and
// lets caib show manual flash guidance.
func (r *ImageBuildReconciler) failSkippedFlash(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (ctrl.Result, error) {
	message := skippedFlashMessage(imageBuild)
	if err := r.updateStatus(ctx, imageBuild, phaseFailed, message, func(ib *automotivev1alpha1.ImageBuild) {
		ib.Status.Flash = &automotivev1alpha1.FlashOutcomeStatus{Enabled: true, State: phaseFailed, Message: message}
	}); err != nil {
		return ctrl.Result{}, err
	}
	if cleanupErr := r.cleanupTransientSecrets(ctx, imageBuild, r.Log); cleanupErr != nil {
		return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
	}
	return ctrl.Result{}, nil
}

func (r *ImageBuildReconciler) checkBuildProgress(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.CheckBuildProgress")
	defer controllerutils.EndSpanWithError(span, &err)

	log := r.buildLogger(imageBuild)

	pipelineRun := &tektonv1.PipelineRun{}
	err = r.Get(ctx, types.NamespacedName{
		Name:      imageBuild.Status.PipelineRunName,
		Namespace: imageBuild.Namespace,
	}, pipelineRun)
	if err != nil && !errors.IsNotFound(err) {
		return ctrl.Result{}, err
	}

	if errors.IsNotFound(err) {
		return r.startNewBuild(ctx, imageBuild)
	}

	if !isPipelineRunCompleted(pipelineRun) {
		return ctrl.Result{RequeueAfter: time.Second * 30}, nil
	}

	if isPipelineRunSuccessful(pipelineRun) {
		// A flash that was requested but skipped must not be reported as a
		// successful build and flash; the operator fails it instead.
		if imageBuild.Spec.IsFlashEnabled() && !pipelineRanFlash(pipelineRun) {
			return r.failSkippedFlash(ctx, imageBuild)
		}

		aibImageUsed, builderImageUsed := extractProvenance(pipelineRun, imageBuild.Spec.GetAIBImage())
		leaseID := ""
		if imageBuild.Spec.IsFlashEnabled() {
			leaseID = extractLeaseID(pipelineRun)
		}

		msg := "Build completed successfully"
		if imageBuild.Spec.IsFlashEnabled() {
			msg = "Build and flash completed successfully"
		}

		if err := r.updateStatus(ctx, imageBuild, phaseCompleted, msg, func(ib *automotivev1alpha1.ImageBuild) {
			ib.Status.AIBImageUsed = aibImageUsed
			ib.Status.BuilderImageUsed = builderImageUsed
			if leaseID != "" {
				ib.Status.LeaseID = leaseID
			}
		}); err != nil {
			return ctrl.Result{}, err
		}

		// Cleanup transient secrets
		cleanupErr := r.cleanupTransientSecrets(ctx, imageBuild, r.Log)

		// Write lease back to workspace for reuse by subsequent builds
		if imageBuild.Spec.Workspace != "" && imageBuild.Status.LeaseID != "" {
			r.updateWorkspaceLease(ctx, imageBuild, log)
		}

		if cleanupErr != nil {
			return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
		}
		return ctrl.Result{}, nil
	}

	cleanupErr := r.cleanupTransientSecrets(ctx, imageBuild, r.Log)

	if pipelineRun.IsCancelled() || pipelineRun.IsGracefullyCancelled() || pipelineCancelled(pipelineRun) {
		if imageBuild.Status.Phase == phaseCancelled {
			if cleanupErr != nil {
				return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
			}
			return ctrl.Result{}, nil
		}
		if err := r.updateStatus(ctx, imageBuild, phaseCancelled, "Build cancelled by user"); err != nil {
			log.Error(err, "Failed to update status to Cancelled")
			return ctrl.Result{}, err
		}
		if cleanupErr != nil {
			return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
		}
		return ctrl.Result{}, nil
	}

	if err := r.updateStatus(ctx, imageBuild, phaseFailed, r.pipelineRunFailureDetail(ctx, pipelineRun)); err != nil {
		log.Error(err, "Failed to update status to Failed")
		return ctrl.Result{}, err
	}
	if cleanupErr != nil {
		return ctrl.Result{RequeueAfter: secretCleanupRequeue}, nil
	}
	return ctrl.Result{}, nil
}

// failOnTerminalConfig fails the build when err is a terminal configuration
// error, which no retry can fix, and reports whether it did.
func (r *ImageBuildReconciler) failOnTerminalConfig(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild, err error) (bool, error) {
	if !stderrors.Is(err, errTerminalConfig) {
		return false, nil
	}
	msg := strings.TrimSuffix(err.Error(), ": "+errTerminalConfig.Error())
	return true, r.updateStatus(ctx, imageBuild, phaseFailed, msg)
}

func (r *ImageBuildReconciler) startNewBuild(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (result ctrl.Result, err error) {
	ctx, span := ibTracer.Start(ctx, "ImageBuild.StartNewBuild")
	defer controllerutils.EndSpanWithError(span, &err)

	// PVC is now created via VolumeClaimTemplate in createBuildPipelineRun
	// to ensure proper zone affinity with WaitForFirstConsumer
	if err := r.createBuildPipelineRun(ctx, imageBuild); err != nil {
		if failed, statusErr := r.failOnTerminalConfig(ctx, imageBuild, err); failed {
			return ctrl.Result{}, statusErr
		}
		return ctrl.Result{}, fmt.Errorf("failed to create build PipelineRun: %w", err)
	}

	return ctrl.Result{RequeueAfter: time.Second * 30}, nil
}

func (r *ImageBuildReconciler) createBuildPipelineRun(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) error {
	log := r.buildLogger(imageBuild)
	log.Info("Creating PipelineRun for ImageBuild")

	exportFormat := r.resolveExportFormat(ctx, imageBuild)

	// Fetch OperatorConfig from the operator namespace to get build configuration
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	err := r.Get(ctx, types.NamespacedName{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig)
	if err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to get OperatorConfig configuration: %w", err)
	}

	// Fail closed: secureBuild must not silently fall back to the cluster pipeline
	if imageBuild.Spec.SecureBuild && (err != nil || operatorConfig.Spec.OSBuilds == nil) {
		return fmt.Errorf("secureBuild requested but OperatorConfig or spec.osBuilds is not available: %w", errTerminalConfig)
	}

	var buildConfig *tasks.BuildConfig
	if err == nil {
		buildConfig = buildConfigFromOperatorConfig(operatorConfig)
	}
	if buildConfig != nil && imageBuild.Spec.SecureBuild {
		if err := r.configureSecureTaskBundle(ctx, imageBuild, operatorConfig, buildConfig, true); err != nil {
			return err
		}
	}
	clusterRegistryRoute, err := r.clusterRegistryRoute(ctx, operatorConfig)
	if err != nil {
		return err
	}
	if validationErr := validateSecureRegistryRoute(imageBuild, clusterRegistryRoute); validationErr != nil {
		return fmt.Errorf("%v: %w", validationErr, errTerminalConfig)
	}
	flash, err := resolveFlashTarget(imageBuild, operatorConfig, clusterRegistryRoute)
	if err != nil {
		return err
	}
	if flash != nil && imageBuild.Spec.Workspace != "" {
		if flash.workspaceLease, err = r.workspaceLease(ctx, imageBuild); err != nil {
			return err
		}
	}
	if err := validateManifestConfigMapContents(imageBuild); err != nil {
		return fmt.Errorf("failed to create manifest ConfigMap: %w", err)
	}
	creds, err := r.flashOCICredentials(ctx, imageBuild, flash)
	if err != nil {
		return err
	}
	cacheAffinity, err := r.buildCacheNodeAffinity(ctx, imageBuild)
	if err != nil {
		return err
	}
	flashAuthSecret := ""
	if creds != nil {
		flashAuthSecret = flashOCIAuthSecretName(imageBuild)
	}
	pipelineRun, err := newPipelineRun(pipelineRunInputs{
		build:             imageBuild,
		operatorConfig:    operatorConfig,
		buildConfig:       buildConfig,
		exportFormat:      exportFormat,
		extraArgs:         r.resolveExtraArgs(ctx, imageBuild),
		registryRoute:     clusterRegistryRoute,
		flash:             flash,
		manifestConfigMap: manifestConfigMapName(imageBuild),
		flashAuthSecret:   flashAuthSecret,
		cacheAffinity:     cacheAffinity,
	})
	if err != nil {
		return fmt.Errorf("failed to plan PipelineRun: %w", err)
	}
	if creds != nil {
		if err := r.writeFlashOCIAuthSecret(ctx, imageBuild, creds); err != nil {
			return err
		}
	}

	// Create an internal ConfigMap from the inline manifest content.
	if _, err := r.createOrUpdateManifestConfigMap(ctx, imageBuild); err != nil {
		return fmt.Errorf("failed to create manifest ConfigMap: %w", err)
	}

	if err := r.Create(ctx, pipelineRun); err != nil {
		return fmt.Errorf("failed to create PipelineRun: %w", err)
	}

	fresh := &automotivev1alpha1.ImageBuild{}
	if err := r.Get(ctx, types.NamespacedName{Name: imageBuild.Name, Namespace: imageBuild.Namespace}, fresh); err != nil {
		return fmt.Errorf("failed to get fresh ImageBuild: %w", err)
	}

	fresh.Status.PipelineRunName = pipelineRun.Name
	fresh.Status.ResolvedExportFormat = exportFormat
	fresh.Status.OCIRepoImagesUsed = append([]string(nil), imageBuild.Spec.GetOCIRepoImages()...)
	if err := r.Status().Update(ctx, fresh); err != nil {
		return fmt.Errorf("failed to update ImageBuild with PipelineRun name: %w", err)
	}
	r.emitEventf(
		fresh,
		corev1.EventTypeNormal,
		eventReasonPipelineRunReady,
		"PipelineRun created: name=%s mode=%s target=%s arch=%s toDisk=%t flash=%t",
		pipelineRun.Name,
		fresh.Spec.GetMode(),
		fresh.Spec.GetTarget(),
		fresh.Spec.Architecture,
		fresh.Spec.GetBuildDiskImage(),
		fresh.Spec.IsFlashEnabled(),
	)

	log.Info("Successfully created PipelineRun", "name", pipelineRun.Name)
	return nil
}

func manifestConfigMapName(imageBuild *automotivev1alpha1.ImageBuild) string {
	return safeDerivedName(imageBuild.Name, "-manifest")
}

func validateManifestConfigMapContents(imageBuild *automotivev1alpha1.ImageBuild) error {
	manifestContent := imageBuild.Spec.GetManifest()
	lockfile := imageBuild.Spec.GetLockfile()
	if err := automotivev1alpha1.ValidateAIBLockfile(lockfile); err != nil {
		return err
	}
	if lockfile != "" && imageBuild.Spec.GetMode() == "disk" {
		return fmt.Errorf("lockfile is not supported for disk mode")
	}
	if len(manifestContent)+len(lockfile) > automotivev1alpha1.MaxAIBLockfileSize {
		return fmt.Errorf("manifest and lockfile exceed %d byte limit", automotivev1alpha1.MaxAIBLockfileSize)
	}
	return nil
}

// createOrUpdateManifestConfigMap creates or updates a ConfigMap containing the inline
// manifest content from the ImageBuild spec
func (r *ImageBuildReconciler) createOrUpdateManifestConfigMap(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (string, error) {
	if err := validateManifestConfigMapContents(imageBuild); err != nil {
		return "", err
	}
	configMapName := manifestConfigMapName(imageBuild)
	manifestContent := imageBuild.Spec.GetManifest()
	lockfile := imageBuild.Spec.GetLockfile()

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      configMapName,
			Namespace: imageBuild.Namespace,
		},
	}

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = map[string]string{
			"app.kubernetes.io/managed-by":                  "automotive-dev-operator",
			"app.kubernetes.io/part-of":                     "automotive-dev",
			"automotive.sdv.cloud.redhat.com/build-name":    imageBuild.Name,
			"automotive.sdv.cloud.redhat.com/resource-type": "manifest",
		}
		manifestKey := imageBuild.Spec.GetManifestFileName()
		if manifestKey == "" {
			manifestKey = "manifest.aib.yml"
		}
		cm.Data = map[string]string{
			manifestKey: manifestContent,
		}
		if source := imageBuild.Spec.GetGitSource(); source != nil {
			cm.Data = map[string]string{"git-manifest-path": source.ManifestPath}
		}

		if lockfile != "" {
			cm.Data["aib.lock"] = lockfile
		}

		if customDefs := imageBuild.Spec.GetCustomDefs(); len(customDefs) > 0 {
			cm.Data["custom-definitions.env"] = strings.Join(customDefs, "\n")
		}
		if extraArgs := r.resolveExtraArgs(ctx, imageBuild); len(extraArgs) > 0 {
			cm.Data["aib-extra-args.txt"] = strings.Join(extraArgs, "\n")
		}
		if rootPw := imageBuild.Spec.GetRootPassword(); rootPw != "" {
			cm.Data["root-password.txt"] = rootPw
		}

		return controllerutil.SetControllerReference(imageBuild, cm, r.Scheme)
	})
	if err != nil {
		return "", fmt.Errorf("failed to create or update manifest ConfigMap %q: %w", configMapName, err)
	}

	return configMapName, nil
}

// updateWorkspaceLease writes the acquired lease back to the workspace so subsequent builds can reuse it.
func (r *ImageBuildReconciler) updateWorkspaceLease(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild, log logr.Logger) {
	ws := &automotivev1alpha1.Workspace{}
	if err := r.Get(ctx, types.NamespacedName{Name: imageBuild.Spec.Workspace, Namespace: imageBuild.Namespace}, ws); err != nil {
		log.Error(err, "Failed to get workspace for lease write-back", "workspace", imageBuild.Spec.Workspace)
		return
	}
	if ws.Spec.LeaseID == imageBuild.Status.LeaseID {
		return
	}
	patch := client.MergeFrom(ws.DeepCopy())
	ws.Spec.LeaseID = imageBuild.Status.LeaseID
	if err := r.Patch(ctx, ws, patch); err != nil {
		log.Error(err, "Failed to write lease back to workspace", "workspace", ws.Name, "lease", imageBuild.Status.LeaseID)
	} else {
		log.Info("Wrote lease back to workspace", "workspace", ws.Name, "lease", imageBuild.Status.LeaseID)
	}
}

// cleanupTransientSecrets attempts to delete all transient secrets for a
// build. It tries every secret (does not short-circuit) and returns an error
// if any deletion failed, so the caller can schedule a retry.
func (r *ImageBuildReconciler) cleanupTransientSecrets(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	log logr.Logger,
) error {
	var firstErr error
	collect := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	uid := imageBuild.UID
	if imageBuild.Spec.SecretRef != "" {
		collect(r.deleteSecret(ctx, imageBuild.Namespace, imageBuild.Spec.SecretRef, "registry auth", log, uid))
	}
	if imageBuild.Spec.PushSecretRef != "" {
		collect(r.deleteSecret(ctx, imageBuild.Namespace, imageBuild.Spec.PushSecretRef, "push auth", log, uid))
	}
	if flashSecretRef := imageBuild.Spec.GetFlashClientConfigSecretRef(); flashSecretRef != "" {
		collect(r.deleteSecret(ctx, imageBuild.Namespace, flashSecretRef, "flash client config", log, uid))
	}
	collect(r.deleteSecret(ctx, imageBuild.Namespace, imageBuild.Name+"-flash-oci-auth", "flash OCI auth", log, uid))
	if s3SecretRef := imageBuild.Spec.GetS3CredentialsSecret(); s3SecretRef != "" {
		collect(r.deleteSecret(ctx, imageBuild.Namespace, s3SecretRef, "S3 credentials", log, uid))
	}
	return firstErr
}

// deleteSecret deletes a secret only if it is owned by the given ImageBuild
// (i.e. has a matching controller owner reference). User-provided shared
// secrets are left untouched. Returns nil on success, if the secret is
// already gone, or if it is not owned by this build.
func (r *ImageBuildReconciler) deleteSecret(
	ctx context.Context,
	namespace, secretName, secretType string,
	log logr.Logger,
	ownerUID types.UID,
) error {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: namespace}, secret); err != nil {
		if errors.IsNotFound(err) {
			return nil
		}
		log.Error(err, "Failed to get "+secretType+" secret (will retry)", "secret", secretName)
		return err
	}

	owner := metav1.GetControllerOf(secret)
	if owner == nil || owner.UID != ownerUID {
		log.V(1).Info("Skipping deletion of "+secretType+" secret not owned by this build", "secret", secretName)
		return nil
	}

	if err := r.Delete(ctx, secret, client.Preconditions{UID: &secret.UID}); err != nil {
		if errors.IsNotFound(err) {
			return nil
		}
		log.Error(err, "Failed to delete "+secretType+" secret (will retry)", "secret", secretName)
		return err
	}
	log.Info("Deleted "+secretType+" secret", "secret", secretName)
	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *ImageBuildReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.Add(r.trackBuildMetrics(mgr)); err != nil {
		return fmt.Errorf("failed to register metrics tracker: %w", err)
	}

	b := ctrl.NewControllerManagedBy(mgr).
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		For(&automotivev1alpha1.ImageBuild{}).
		Owns(&corev1.Pod{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.Secret{}, builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	// Watching the runs needs their CRDs: the cache syncs every watch before the
	// controller starts, so a watch on an absent CRD would keep the manager from
	// starting. Without them the controller's requeues pick the runs up.
	installed, err := controllerutils.TektonInstalled(mgr.GetRESTMapper(), "PipelineRun", "TaskRun")
	if err != nil {
		return err
	}
	if installed {
		b = b.Owns(&tektonv1.PipelineRun{}).Owns(&tektonv1.TaskRun{})
	} else {
		mgr.GetLogger().Info("Tekton is not installed; the ImageBuild controller polls its runs instead of watching them")
		if err := controllerutils.WatchForTekton(mgr); err != nil {
			return err
		}
	}

	return b.Complete(r)
}

func isTaskRunCompleted(taskRun *tektonv1.TaskRun) bool {
	return taskRun.Status.CompletionTime != nil && !taskRun.Status.CompletionTime.IsZero()
}

func isPipelineRunCompleted(pipelineRun *tektonv1.PipelineRun) bool {
	return pipelineRun.Status.CompletionTime != nil && !pipelineRun.Status.CompletionTime.IsZero()
}

func isPipelineRunSuccessful(pipelineRun *tektonv1.PipelineRun) bool {
	conditions := pipelineRun.Status.Conditions
	if len(conditions) == 0 {
		return false
	}

	for _, condition := range conditions {
		if condition.Type == conditionSucceeded {
			return condition.Status == "True"
		}
	}
	return false
}

func pipelineRunFailureMessage(pipelineRun *tektonv1.PipelineRun) string {
	for _, condition := range pipelineRun.Status.Conditions {
		if condition.Type == conditionSucceeded && condition.Status != "True" && condition.Message != "" {
			return fmt.Sprintf("Build failed: %s", condition.Message)
		}
	}
	return "Build failed"
}

// pipelineTaskLabel maps pipeline task names to user-friendly labels for error messages.
var pipelineTaskLabel = map[string]string{
	tasks.PipelineTaskBuildImage: "Image build failed",
	"push-disk-artifact":         "Disk image push failed",
	"flash-image":                "Flash failed",
}

func (r *ImageBuildReconciler) pipelineRunFailureDetail(ctx context.Context, pipelineRun *tektonv1.PipelineRun) string {
	for _, child := range pipelineRun.Status.ChildReferences {
		taskRun := &tektonv1.TaskRun{}
		if err := r.Get(ctx, types.NamespacedName{
			Name:      child.Name,
			Namespace: pipelineRun.Namespace,
		}, taskRun); err != nil {
			continue
		}
		if isTaskRunCompleted(taskRun) && !isTaskRunSuccessful(taskRun) {
			label := pipelineTaskLabel[child.PipelineTaskName]
			if label == "" {
				label = fmt.Sprintf("Task %q failed", child.PipelineTaskName)
			}
			return taskRunFailureMessage(taskRun, label)
		}
	}
	return pipelineRunFailureMessage(pipelineRun)
}

func taskRunFailureMessage(taskRun *tektonv1.TaskRun, fallback string) string {
	for _, condition := range taskRun.Status.Conditions {
		if condition.Type == conditionSucceeded && condition.Status != corev1.ConditionTrue && condition.Message != "" {
			return fmt.Sprintf("%s: %s", fallback, condition.Message)
		}
	}
	return fallback
}

// extractProvenance extracts build provenance information from PipelineRun results
// buildTiming holds the timing and cost breakdown written by build_image.sh.
type buildTiming struct {
	SetupS             float64 `json:"setup_s"`
	BuildS             float64 `json:"build_s"`
	PostBuildS         float64 `json:"post_build_s"`
	ArtifactBytes      *int64  `json:"artifact_bytes"`
	DownloadedBytes    *int64  `json:"downloaded_bytes"`
	PeakWorkspaceBytes *int64  `json:"peak_workspace_bytes"`
}

func parseBuildTiming(value string) (buildTiming, bool) {
	var timing buildTiming
	if err := json.Unmarshal([]byte(value), &timing); err != nil {
		return buildTiming{}, false
	}
	return timing, true
}

// cost returns nil when the build step measured nothing, as older task
// definitions do. Negative values would fail status schema validation.
func (t buildTiming) cost() *automotivev1alpha1.BuildCost {
	measured := func(value *int64) *int64 {
		if value == nil || *value < 0 {
			return nil
		}
		return new(*value)
	}
	cost := &automotivev1alpha1.BuildCost{
		ArtifactBytes:      measured(t.ArtifactBytes),
		DownloadedBytes:    measured(t.DownloadedBytes),
		PeakWorkspaceBytes: measured(t.PeakWorkspaceBytes),
	}
	if *cost == (automotivev1alpha1.BuildCost{}) {
		return nil
	}
	return cost
}

// recordBuildMetrics records Prometheus metrics from a completed build.
func recordBuildMetrics(imageBuild *automotivev1alpha1.ImageBuild, pipelineRun *tektonv1.PipelineRun, status string) {
	mode := imageBuild.Spec.GetMode()
	distro := imageBuild.Spec.GetDistro()
	target := imageBuild.Spec.GetTarget()
	arch := imageBuild.Spec.Architecture
	labels := buildMetricLabels(imageBuild, status)

	BuildTotal.WithLabelValues(labels...).Inc()

	// Record wall-clock duration from CR timestamps
	start := imageBuild.Status.StartTime
	if imageBuild.Status.TerminalResult != nil && imageBuild.Status.TerminalResult.StartedAt != nil {
		start = imageBuild.Status.TerminalResult.StartedAt
	}
	if end := buildCompletionTime(imageBuild); start != nil && end != nil {
		duration := end.Sub(start.Time).Seconds()
		BuildDuration.WithLabelValues(labels...).Observe(duration)
	}

	// Record phase-level timing and cost from the build-timing Tekton result
	if status != buildStatusSuccess || pipelineRun == nil {
		return
	}
	for _, result := range pipelineRun.Status.Results {
		if result.Name != "build-timing" {
			continue
		}
		timing, ok := parseBuildTiming(result.Value.StringVal)
		if !ok {
			break
		}
		phaseLabels := []string{mode, distro, target}
		BuildPhaseDuration.WithLabelValues(append(phaseLabels, "setup")...).Observe(timing.SetupS)
		BuildPhaseDuration.WithLabelValues(append(phaseLabels, "build")...).Observe(timing.BuildS)
		BuildPhaseDuration.WithLabelValues(append(phaseLabels, "post_build")...).Observe(timing.PostBuildS)
		if cost := timing.cost(); cost != nil {
			costLabels := []string{mode, distro, target, artifactFormat(imageBuild), arch}
			if cost.ArtifactBytes != nil {
				BuildArtifactBytes.WithLabelValues(costLabels...).Observe(float64(*cost.ArtifactBytes))
			}
			if cost.DownloadedBytes != nil {
				BuildDownloadedBytes.WithLabelValues(costLabels...).Observe(float64(*cost.DownloadedBytes))
			}
			if cost.PeakWorkspaceBytes != nil {
				BuildPeakWorkspaceBytes.WithLabelValues(costLabels...).Observe(float64(*cost.PeakWorkspaceBytes))
			}
		}
		break
	}
}

func (r *ImageBuildReconciler) recordPipelineFlashDuration(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	pipelineRun *tektonv1.PipelineRun,
	status string,
) {
	for _, child := range pipelineRun.Status.ChildReferences {
		if child.PipelineTaskName != "flash-image" {
			continue
		}
		taskRun := &tektonv1.TaskRun{}
		if err := r.Get(ctx, types.NamespacedName{
			Name:      child.Name,
			Namespace: pipelineRun.Namespace,
		}, taskRun); err != nil {
			break
		}
		recordFlashDuration(imageBuild, taskRun, status)
		return
	}
}

func recordFlashDuration(imageBuild *automotivev1alpha1.ImageBuild, taskRun *tektonv1.TaskRun, status string) {
	target := imageBuild.Spec.GetTarget()

	if taskRun.Status.CompletionTime != nil {
		duration := taskRun.Status.CompletionTime.Sub(taskRun.CreationTimestamp.Time).Seconds()
		FlashDuration.WithLabelValues(target, status).Observe(duration)
	}
}

func extractProvenance(pipelineRun *tektonv1.PipelineRun, aibImage string) (aibImageUsed, builderImageUsed string) {
	aibImageUsed = aibImage // Always record the AIB image that was requested

	// Extract builder image from pipeline result (written by build-image task)
	for _, result := range pipelineRun.Status.Results {
		if result.Name == "builder-image" {
			builderImageUsed = result.Value.StringVal
			break
		}
	}

	return aibImageUsed, builderImageUsed
}

// extractLeaseID extracts the Jumpstarter lease ID from PipelineRun results
func extractLeaseID(pipelineRun *tektonv1.PipelineRun) string {
	for _, result := range pipelineRun.Status.Results {
		if result.Name == "lease-id" {
			return result.Value.StringVal
		}
	}
	return ""
}

func s3Prefix(imageBuild *automotivev1alpha1.ImageBuild) string {
	if p := imageBuild.Spec.GetS3Prefix(); p != "" {
		return p
	}
	return "builds/" + imageBuild.Name
}

func isTaskRunSuccessful(taskRun *tektonv1.TaskRun) bool {
	conditions := taskRun.Status.Conditions
	if len(conditions) == 0 {
		return false
	}

	return conditions[0].Status == corev1.ConditionTrue
}

func (r *ImageBuildReconciler) createUploadPod(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) error {
	log := r.buildLogger(imageBuild)

	podName := safeDerivedName(imageBuild.Name, "-upload-pod")
	existingPod := &corev1.Pod{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      podName,
		Namespace: imageBuild.Namespace,
	}, existingPod)

	if err == nil {
		if existingPod.Status.Phase == corev1.PodRunning {
			log.Info("Upload pod already exists and is running", "pod", podName)
			return nil
		}
	} else if !errors.IsNotFound(err) {
		return fmt.Errorf("error checking for existing pod: %w", err)
	}

	// Fetch OperatorConfig to inherit nodeSelector and tolerations for the upload pod.
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to get OperatorConfig: %w", err)
	}
	// The upload pod is the first consumer of the per-build PVC, which binds
	// where the pod runs, so the pod runs where the build can also mount the
	// workspace's build-cache PVC. Reading it first leaves nothing behind when
	// the cache is gone.
	cacheAffinity, err := r.buildCacheNodeAffinity(ctx, imageBuild)
	if err != nil {
		return err
	}
	// Uploads land on a per-build PVC, which becomes the build's shared workspace.
	// A workspace's build-cache PVC never does: only the build task mounts it.
	workspacePVCName, err := r.getOrCreateWorkspacePVC(ctx, imageBuild)
	if err != nil {
		return err
	}

	if imageBuild.Status.PVCName != workspacePVCName {
		fresh := &automotivev1alpha1.ImageBuild{}
		nsName := types.NamespacedName{Name: imageBuild.Name, Namespace: imageBuild.Namespace}
		if err := r.Get(ctx, nsName, fresh); err != nil {
			return fmt.Errorf("failed to get fresh ImageBuild: %w", err)
		}

		fresh.Status.PVCName = workspacePVCName
		if err := r.Status().Update(ctx, fresh); err != nil {
			return fmt.Errorf("failed to update ImageBuild status with PVC name: %w", err)
		}

		imageBuild.Status.PVCName = workspacePVCName
	}

	agentService := workspaceagent.UploadServiceName(imageBuild.Name)
	labels := map[string]string{
		"app.kubernetes.io/managed-by":                    "automotive-dev-operator",
		"automotive.sdv.cloud.redhat.com/imagebuild-name": imageBuild.Name,
		"app.kubernetes.io/name":                          "upload-pod",
		uploadAgentLabel:                                  agentService,
	}

	if err := r.ensureUploadAgentAccess(ctx, imageBuild, agentService); err != nil {
		return err
	}
	limits := buildapi.LoadLimitsFromConfig(operatorConfig.Spec.BuildAPI)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: imageBuild.Namespace,
			Labels:    labels,
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion:         imageBuild.APIVersion,
					Kind:               imageBuild.Kind,
					Name:               imageBuild.Name,
					UID:                imageBuild.UID,
					Controller:         new(true),
					BlockOwnerDeletion: new(true),
				},
			},
		},
		Spec: corev1.PodSpec{
			// The agent never calls the API, and a token for any account in
			// the namespace can pull other users' images from the registry.
			AutomountServiceAccountToken: new(false),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsUser:    ptr.To[int64](1000),
				RunAsGroup:   ptr.To[int64](1000),
				FSGroup:      ptr.To[int64](1000),
				RunAsNonRoot: new(true),
			},
			Containers: []corev1.Container{
				{
					// The workspace agent takes the build's files, as a
					// workspace's takes a sync, so nothing execs into the pod.
					Name:  "agent",
					Image: r.agentImage(operatorConfig),
					Command: []string{"/workspace-agent", "serve",
						"--state-dir", uploadAgentState,
						"--workdir", "/workspace/shared",
						"--workspace", "/workspace/shared",
						"--export-dir", uploadAgentState + "/export",
						"--max-upload", strconv.FormatInt(limits.MaxTotalUploadSize, 10),
						"--max-file", strconv.FormatInt(limits.MaxUploadFileSize, 10),
						"--build-uploads",
					},
					Ports: []corev1.ContainerPort{{Name: "agent", ContainerPort: workspaceagent.APIPort, Protocol: corev1.ProtocolTCP}},
					ReadinessProbe: &corev1.Probe{
						ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
							Path: "/healthz", Port: intstr.FromInt32(workspaceagent.APIPort), Scheme: corev1.URISchemeHTTPS,
						}},
						PeriodSeconds: 2,
					},
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("100m"),
							corev1.ResourceMemory: resource.MustParse("64Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("500m"),
							corev1.ResourceMemory: resource.MustParse("256Mi"),
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "workspace", MountPath: "/workspace/shared"},
						{Name: "agent-state", MountPath: uploadAgentState},
						{Name: "agent-token", MountPath: workspaceagent.TokenDir, ReadOnly: true},
						{Name: "agent-tls", MountPath: workspaceagent.TLSDir, ReadOnly: true},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "workspace",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
							ClaimName: workspacePVCName,
						},
					},
				},
				{Name: "agent-state", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				// Readable by the pod's group, which the agent runs in.
				{Name: "agent-token", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
					SecretName: workspaceagent.UploadTokenSecretName(imageBuild.Name), DefaultMode: ptr.To[int32](0o440),
				}}},
				{Name: "agent-tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
					SecretName: workspaceagent.UploadTLSSecretName(imageBuild.Name), DefaultMode: ptr.To[int32](0o440),
				}}},
			},
		},
	}

	// Apply the same scheduling constraints used by build pods so the upload
	// pod lands in the same AZ and architecture, ensuring the WaitForFirstConsumer
	// PVC is provisioned on a topology reachable by the build pod.
	if operatorConfig.Spec.OSBuilds != nil && len(operatorConfig.Spec.OSBuilds.NodeSelector) > 0 {
		pod.Spec.NodeSelector = operatorConfig.Spec.OSBuilds.NodeSelector
	}
	if operatorConfig.Spec.OSBuilds != nil && len(operatorConfig.Spec.OSBuilds.Tolerations) > 0 {
		pod.Spec.Tolerations = operatorConfig.Spec.OSBuilds.Tolerations
	}
	required := cacheAffinity
	if imageBuild.Spec.Architecture != "" {
		required = andNodeSelectors(&corev1.NodeSelector{
			NodeSelectorTerms: []corev1.NodeSelectorTerm{
				{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{
							Key:      corev1.LabelArchStable,
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{controllerutils.NormalizeArchToK8s(imageBuild.Spec.Architecture)},
						},
					},
				},
			},
		}, cacheAffinity)
	}
	if required != nil {
		pod.Spec.Affinity = &corev1.Affinity{
			NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: required},
		}
	}

	if err := r.Create(ctx, pod); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("failed to create upload pod: %w", err)
	}
	r.emitEventf(
		imageBuild,
		corev1.EventTypeNormal,
		eventReasonUploadPodReady,
		"Upload pod ready: pod=%s pvc=%s",
		podName,
		workspacePVCName,
	)

	log.Info("Created upload pod, will check status on next reconciliation", "pod", podName)
	return nil
}

// resolveBuildConfig fetches OperatorConfig and returns a BuildConfig for task generation.
// Returns a minimal BuildConfig with defaults if OperatorConfig is unavailable.
func (r *ImageBuildReconciler) resolveBuildConfig(ctx context.Context) *tasks.BuildConfig {
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil {
		return &tasks.BuildConfig{}
	}
	bc := &tasks.BuildConfig{
		AutomotiveImageBuilderImage: operatorConfig.Spec.GetImages().GetAutomotiveImageBuilderImage(),
		YQHelperImage:               operatorConfig.Spec.GetImages().GetYQHelperImage(),
		HermetoImage:                operatorConfig.Spec.GetImages().GetHermetoImage(),
		GitCloneImage:               operatorConfig.Spec.GetImages().GetGitCloneImage(),
		DefaultLeaseDuration:        operatorConfig.Spec.Jumpstarter.GetDefaultLeaseDuration(),
	}
	if operatorConfig.Spec.OSBuilds != nil {
		bc.HermetoPrefetch = operatorConfig.Spec.OSBuilds.HermetoPrefetch
		bc.UseMemoryVolumes = operatorConfig.Spec.OSBuilds.UseMemoryVolumes
		bc.MemoryVolumeSize = operatorConfig.Spec.OSBuilds.MemoryVolumeSize
		bc.PVCSize = operatorConfig.Spec.OSBuilds.PVCSize
		bc.RuntimeClassName = operatorConfig.Spec.OSBuilds.RuntimeClassName
		bc.BuildTimeoutMinutes = operatorConfig.Spec.OSBuilds.GetBuildTimeoutMinutes()
		bc.FlashTimeoutMinutes = operatorConfig.Spec.OSBuilds.GetFlashTimeoutMinutes()
		controllerutils.ApplyTrustedCABundleFromOSBuilds(bc, operatorConfig.Spec.OSBuilds)
	}

	controllerutils.ApplyOCIVolumesConfig(bc, &operatorConfig.Spec)

	return bc
}

type targetDefaults struct {
	Architecture  string   `yaml:"architecture"`
	DefaultFormat string   `yaml:"defaultFormat"`
	ExtraArgs     []string `yaml:"extraArgs"`
}

func (r *ImageBuildReconciler) getTargetDefaults(ctx context.Context, target string) *targetDefaults {
	if target == "" {
		return nil
	}
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      "aib-target-defaults",
		Namespace: controllerutils.OperatorNamespace(),
	}, cm); err != nil {
		if !errors.IsNotFound(err) {
			r.Log.Error(err, "Failed to read aib-target-defaults ConfigMap, falling back to defaults")
		}
		return nil
	}
	data, ok := cm.Data["target-defaults.yaml"]
	if !ok {
		return nil
	}
	var parsed struct {
		Targets map[string]targetDefaults `yaml:"targets"`
	}
	if err := yaml.Unmarshal([]byte(data), &parsed); err != nil {
		return nil
	}
	if t, ok := parsed.Targets[target]; ok {
		return &t
	}
	return nil
}

// resolveExportFormat returns the effective export format for a build.
// Priority: user-specified Export.Format > target-defaults ConfigMap defaultFormat > "qcow2".
func (r *ImageBuildReconciler) resolveExportFormat(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) string {
	if imageBuild.Spec.Export != nil && imageBuild.Spec.Export.Format != "" {
		return imageBuild.Spec.Export.Format
	}
	target := imageBuild.Spec.GetTarget()
	if td := r.getTargetDefaults(ctx, target); td != nil && td.DefaultFormat != "" {
		r.buildLogger(imageBuild).Info("Resolved export format from target-defaults",
			"target", target, "format", td.DefaultFormat)
		return td.DefaultFormat
	}
	return "qcow2"
}

// resolveExtraArgs returns the effective AIB extra args for a build.
// Priority: user-specified AIBExtraArgs > target-defaults ConfigMap extraArgs > empty.
func (r *ImageBuildReconciler) resolveExtraArgs(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) []string {
	if specArgs := imageBuild.Spec.GetAIBExtraArgs(); len(specArgs) > 0 {
		return specArgs
	}
	target := imageBuild.Spec.GetTarget()
	if td := r.getTargetDefaults(ctx, target); td != nil && len(td.ExtraArgs) > 0 {
		r.buildLogger(imageBuild).Info("Resolved extra args from target-defaults",
			"target", target, "extraArgs", td.ExtraArgs)
		return td.ExtraArgs
	}
	return nil
}

func (r *ImageBuildReconciler) updateStatus(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	phase, message string,
	mutations ...func(*automotivev1alpha1.ImageBuild),
) error {
	fresh := &automotivev1alpha1.ImageBuild{}
	if err := r.Get(ctx, types.NamespacedName{
		Name:      imageBuild.Name,
		Namespace: imageBuild.Namespace,
	}, fresh); err != nil {
		return err
	}

	if fresh.Status.TerminalResult != nil && phase != automotivev1alpha1.ImageBuildPhaseExpired {
		return nil
	}
	if fresh.Status.Phase == phaseCancelled && phase != phaseCancelled && phase != automotivev1alpha1.ImageBuildPhaseExpired {
		return nil
	}
	if fresh.Status.Phase == automotivev1alpha1.ImageBuildPhaseExpired && phase != automotivev1alpha1.ImageBuildPhaseExpired {
		return nil
	}

	patch := client.MergeFromWithOptions(fresh.DeepCopy(), client.MergeFromWithOptimisticLock{})
	oldPhase := fresh.Status.Phase
	oldMessage := fresh.Status.Message

	for _, fn := range mutations {
		fn(fresh)
	}

	phaseChanged := fresh.Status.Phase != phase
	if phase != automotivev1alpha1.ImageBuildPhaseExpired &&
		(isTerminalPhase(phase) || (phaseChanged && fresh.Status.PipelineRunName != "")) {
		if err := r.collectResults(ctx, fresh, isTerminalPhase(phase)); err != nil {
			return err
		}
		if !isTerminalPhase(phase) {
			fresh.Status.CompletionTime = nil
		}
		terminal.Finalize(&fresh.Status, phase, message)
	}

	if phase == automotivev1alpha1.ImageBuildPhaseExpired {
		fresh.Status.PreviousPhase = fresh.Status.Phase
	}

	fresh.Status.Phase = phase
	fresh.Status.Message = message

	if phase == phaseBuilding && fresh.Status.StartTime == nil {
		now := metav1.Now()
		fresh.Status.StartTime = &now
	} else if isTerminalPhase(phase) && fresh.Status.CompletionTime == nil {
		now := metav1.Now()
		fresh.Status.CompletionTime = &now
	}

	setImageBuildConditions(fresh, phase, message)

	if err := r.Status().Patch(ctx, fresh, patch); err != nil {
		return err
	}
	fresh.DeepCopyInto(imageBuild)
	if oldPhase != phase || oldMessage != message {
		r.emitEventf(
			fresh,
			eventTypeForPhase(phase),
			eventReasonPhaseChanged,
			"Phase transitioned: %s -> %s, message=%s, mode=%s target=%s arch=%s toDisk=%t",
			oldPhase,
			phase,
			message,
			fresh.Spec.GetMode(),
			fresh.Spec.GetTarget(),
			fresh.Spec.Architecture,
			fresh.Spec.GetBuildDiskImage(),
		)
		r.emitImageBuildLifecycleEvent(fresh, oldPhase, phase, message)
	}
	return nil
}

func (r *ImageBuildReconciler) emitImageBuildLifecycleEvent(
	imageBuild *automotivev1alpha1.ImageBuild,
	oldPhase, newPhase, message string,
) {
	switch newPhase {
	case phaseUploading:
		r.emitEventf(
			imageBuild,
			corev1.EventTypeNormal,
			eventReasonUploadStarted,
			"Upload started: mode=%s target=%s arch=%s toDisk=%t message=%s",
			imageBuild.Spec.GetMode(),
			imageBuild.Spec.GetTarget(),
			imageBuild.Spec.Architecture,
			imageBuild.Spec.GetBuildDiskImage(),
			message,
		)
	case phaseBuilding:
		reason := eventReasonBuildStarted
		if oldPhase == phaseBuilding {
			reason = eventReasonBuildRunning
		}
		r.emitEventf(
			imageBuild,
			corev1.EventTypeNormal,
			reason,
			"Build %s: mode=%s target=%s arch=%s toDisk=%t flash=%t message=%s",
			strings.ToLower(strings.TrimPrefix(reason, "Build")),
			imageBuild.Spec.GetMode(),
			imageBuild.Spec.GetTarget(),
			imageBuild.Spec.Architecture,
			imageBuild.Spec.GetBuildDiskImage(),
			imageBuild.Spec.IsFlashEnabled(),
			message,
		)
		if imageBuild.Spec.GetBuildDiskImage() {
			diskReason := eventReasonDiskBuildStarted
			if oldPhase == phaseBuilding {
				diskReason = eventReasonDiskBuildRunning
			}
			r.emitEventf(
				imageBuild,
				corev1.EventTypeNormal,
				diskReason,
				"Disk image path active: exportFormat=%s exportOCI=%s mode=%s message=%s",
				imageBuild.Spec.GetExportFormat(),
				imageBuild.Spec.GetExportOCI(),
				imageBuild.Spec.GetMode(),
				message,
			)
		}
	case phaseFailed:
		r.emitEventf(
			imageBuild,
			corev1.EventTypeWarning,
			eventReasonBuildFailed,
			"Build failed: mode=%s target=%s arch=%s toDisk=%t message=%s",
			imageBuild.Spec.GetMode(),
			imageBuild.Spec.GetTarget(),
			imageBuild.Spec.Architecture,
			imageBuild.Spec.GetBuildDiskImage(),
			message,
		)
		if imageBuild.Spec.GetBuildDiskImage() {
			r.emitEventf(
				imageBuild,
				corev1.EventTypeWarning,
				eventReasonDiskBuildFailed,
				"Disk image build failed: exportFormat=%s exportOCI=%s message=%s",
				imageBuild.Spec.GetExportFormat(),
				imageBuild.Spec.GetExportOCI(),
				message,
			)
		}
	case phaseCompleted:
		r.emitEventf(
			imageBuild,
			corev1.EventTypeNormal,
			eventReasonBuildCompleted,
			"Build completed: mode=%s target=%s arch=%s toDisk=%t message=%s",
			imageBuild.Spec.GetMode(),
			imageBuild.Spec.GetTarget(),
			imageBuild.Spec.Architecture,
			imageBuild.Spec.GetBuildDiskImage(),
			message,
		)
		if imageBuild.Spec.GetBuildDiskImage() {
			r.emitEventf(
				imageBuild,
				corev1.EventTypeNormal,
				eventReasonDiskBuildDone,
				"Disk image build completed: exportFormat=%s exportOCI=%s message=%s",
				imageBuild.Spec.GetExportFormat(),
				imageBuild.Spec.GetExportOCI(),
				message,
			)
		}
	}
}

func eventTypeForPhase(phase string) string {
	if phase == phaseFailed {
		return corev1.EventTypeWarning
	}
	return corev1.EventTypeNormal
}

func setImageBuildConditions(imageBuild *automotivev1alpha1.ImageBuild, phase, message string) {
	switch phase {
	case phaseCompleted:
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionProgressing,
			Status:  metav1.ConditionFalse,
			Reason:  "Completed",
			Message: message,
		})
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionReady,
			Status:  metav1.ConditionTrue,
			Reason:  "BuildSucceeded",
			Message: message,
		})
	case phaseFailed, phaseCancelled, automotivev1alpha1.ImageBuildPhaseExpired:
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionProgressing,
			Status:  metav1.ConditionFalse,
			Reason:  phase,
			Message: message,
		})
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionReady,
			Status:  metav1.ConditionFalse,
			Reason:  phase,
			Message: message,
		})
	default:
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionProgressing,
			Status:  metav1.ConditionTrue,
			Reason:  phase,
			Message: message,
		})
		meta.SetStatusCondition(&imageBuild.Status.Conditions, metav1.Condition{
			Type:    automotivev1alpha1.ImageBuildConditionReady,
			Status:  metav1.ConditionFalse,
			Reason:  phase,
			Message: message,
		})
	}
}

func (r *ImageBuildReconciler) emitEventf(
	imageBuild *automotivev1alpha1.ImageBuild,
	eventType, reason, messageFmt string,
	args ...any,
) {
	if r.Recorder == nil || imageBuild == nil {
		return
	}
	r.Recorder.Eventf(imageBuild, nil, eventType, reason, reason, messageFmt, args...)
}

func (r *ImageBuildReconciler) getOrCreateWorkspacePVC(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
) (string, error) {
	log := r.buildLogger(imageBuild)

	if imageBuild.Status.PVCName != "" {
		existingPVC := &corev1.PersistentVolumeClaim{}
		err := r.Get(ctx, types.NamespacedName{
			Name:      imageBuild.Status.PVCName,
			Namespace: imageBuild.Namespace,
		}, existingPVC)

		if err == nil && existingPVC.DeletionTimestamp == nil {
			log.Info("Using existing workspace PVC from status", "pvc", imageBuild.Status.PVCName)
			return imageBuild.Status.PVCName, nil
		}

		log.Info("PVC from status is not available, creating a new one",
			"old-pvc", imageBuild.Status.PVCName)
	}

	// Fetch OperatorConfig to get PVC size and storage class configuration
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	err := r.Get(ctx, types.NamespacedName{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig)

	storageSize := resource.MustParse("8Gi")
	if err == nil && operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.PVCSize != "" {
		storageSize = resource.MustParse(operatorConfig.Spec.OSBuilds.PVCSize)
		log.Info("Using OSBuilds PVCSize", "size", operatorConfig.Spec.OSBuilds.PVCSize)
	}

	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	uniquePVCName := safeDerivedName(fmt.Sprintf("%s-%s", imageBuild.Name, timestamp), "-ws")

	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      uniquePVCName,
			Namespace: imageBuild.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":                    "automotive-dev-operator",
				"automotive.sdv.cloud.redhat.com/imagebuild-name": imageBuild.Name,
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion:         imageBuild.APIVersion,
					Kind:               imageBuild.Kind,
					Name:               imageBuild.Name,
					UID:                imageBuild.UID,
					Controller:         new(true),
					BlockOwnerDeletion: new(true),
				},
			},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{
				corev1.ReadWriteOnce,
			},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: storageSize,
				},
			},
		},
	}

	if imageBuild.Spec.StorageClass != "" {
		pvc.Spec.StorageClassName = &imageBuild.Spec.StorageClass
	} else if err == nil && operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.StorageClass != "" {
		pvc.Spec.StorageClassName = &operatorConfig.Spec.OSBuilds.StorageClass
	}

	if err := r.Create(ctx, pvc); err != nil {
		return "", fmt.Errorf("failed to create workspace PVC: %w", err)
	}

	log.Info("Created new workspace PVC with unique name", "pvc", uniquePVCName)
	return uniquePVCName, nil
}

// shutdownUploadPod deletes the upload pod, and the token and Service its
// agent was reached through.
func (r *ImageBuildReconciler) shutdownUploadPod(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild) error {
	log := r.buildLogger(imageBuild)

	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: imageBuild.Namespace}
	}
	for _, obj := range []client.Object{
		&corev1.Pod{ObjectMeta: meta(safeDerivedName(imageBuild.Name, "-upload-pod"))},
		&corev1.Secret{ObjectMeta: meta(workspaceagent.UploadTokenSecretName(imageBuild.Name))},
		&corev1.Service{ObjectMeta: meta(workspaceagent.UploadServiceName(imageBuild.Name))},
	} {
		if err := r.Delete(ctx, obj); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete upload %T %s: %w", obj, obj.GetName(), err)
		}
	}

	log.Info("Upload pod deleted")
	return nil
}

// agentImage returns the image the upload pod's agent runs: the operator's
// own, or OperatorConfig's when the operator doesn't name it.
func (r *ImageBuildReconciler) agentImage(operatorConfig *automotivev1alpha1.OperatorConfig) string {
	if r.AgentImage != "" {
		return r.AgentImage
	}
	return operatorConfig.Spec.GetImages().GetOperatorImage()
}

const (
	// uploadAgentLabel selects a build's upload pod for its agent Service. Its
	// value is the Service name, which is unique per build, unlike the build
	// name label.
	uploadAgentLabel = "automotive.sdv.cloud.redhat.com/upload-agent"
	// uploadAgentState holds the upload agent's records.
	uploadAgentState = "/var/lib/ado"
)

// ensureUploadAgentAccess creates what reaching the agent in imageBuild's
// upload pod takes: a Secret with its bearer token and a Service with a
// serving certificate, both owned by the build, and the namespace's service
// CA bundle. Someone who created the token would know it, and someone who
// created the Service could point it elsewhere, so it refuses either when
// the build doesn't own it.
func (r *ImageBuildReconciler) ensureUploadAgentAccess(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild, service string) error {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: workspaceagent.UploadTokenSecretName(imageBuild.Name), Namespace: imageBuild.Namespace},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{workspaceagent.TokenKey: []byte(base64.RawURLEncoding.EncodeToString(token))},
	}
	if err := r.createOwned(ctx, imageBuild, secret, &corev1.Secret{}); err != nil {
		return fmt.Errorf("upload agent token: %w", err)
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:        service,
			Namespace:   imageBuild.Namespace,
			Annotations: map[string]string{agentconn.ServingCertAnn: workspaceagent.UploadTLSSecretName(imageBuild.Name)},
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{uploadAgentLabel: service},
			Ports: []corev1.ServicePort{{
				Name: "agent", Protocol: corev1.ProtocolTCP,
				Port: workspaceagent.APIPort, TargetPort: intstr.FromInt32(workspaceagent.APIPort),
			}},
		},
	}
	if err := r.createOwned(ctx, imageBuild, svc, &corev1.Service{}); err != nil {
		return fmt.Errorf("upload agent service: %w", err)
	}
	// Shared by everything in the namespace, so owned by none of it.
	bundle := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name:        agentconn.CABundleConfigMap,
		Namespace:   imageBuild.Namespace,
		Labels:      map[string]string{"app.kubernetes.io/managed-by": "automotive-dev-operator"},
		Annotations: map[string]string{agentconn.InjectCABundleAnn: "true"},
	}}
	if err := r.Create(ctx, bundle); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("service CA bundle: %w", err)
	}
	return nil
}

// createOwned creates obj, owned by imageBuild, or keeps the one already
// there when imageBuild owns it. existing receives that one.
func (r *ImageBuildReconciler) createOwned(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild, obj, existing client.Object) error {
	if err := controllerutil.SetControllerReference(imageBuild, obj, r.Scheme); err != nil {
		return err
	}
	err := r.Create(ctx, obj)
	if !errors.IsAlreadyExists(err) {
		return err
	}
	// The cache holds no Secrets.
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(obj), existing); err != nil {
		return err
	}
	if !metav1.IsControlledBy(existing, imageBuild) {
		return fmt.Errorf("%s exists but does not belong to the build", obj.GetName())
	}
	return nil
}

// extractFlashCredentials extracts username/password from a registry secret for flash OCI auth.
// It first checks for explicit REGISTRY_USERNAME/REGISTRY_PASSWORD keys, then falls back
// to parsing .dockerconfigjson or REGISTRY_AUTH_FILE_CONTENT to decode credentials.
func extractFlashCredentials(secret *corev1.Secret, registryURL string, log logr.Logger) ([]byte, []byte) {
	regUser := secret.Data["REGISTRY_USERNAME"]
	regPass := secret.Data["REGISTRY_PASSWORD"]
	if len(regUser) > 0 && len(regPass) > 0 {
		return regUser, regPass
	}

	// Fall back to docker config JSON
	dockerConfig := secret.Data[".dockerconfigjson"]
	if len(dockerConfig) == 0 {
		dockerConfig = secret.Data["REGISTRY_AUTH_FILE_CONTENT"]
	}
	if len(dockerConfig) == 0 {
		log.Error(nil, "No docker config found in secret", "secret", secret.Name)
		return nil, nil
	}

	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(dockerConfig, &cfg); err != nil {
		log.Error(err, "Failed to parse docker config JSON from secret", "secret", secret.Name)
		return nil, nil
	}

	for key, entry := range cfg.Auths {
		if !registryutil.RegistryHostMatches(key, registryURL) {
			continue
		}
		if user, pass := decodeAuthEntry(entry.Auth, log); user != nil {
			return user, pass
		}
	}
	log.Error(nil, "No matching credentials found in docker config", "secret", secret.Name, "registry", registryURL)
	return nil, nil
}

// ociRepoVolumes returns the OCI repo volume for the PipelineRun PodTemplate.
// If an OCI image ref is provided, uses ImageVolumeSource; otherwise EmptyDir
// so the Task's VolumeMount always resolves.
func ociRepoVolumes(ociRepoImages []string) []corev1.Volume {
	vol := corev1.Volume{Name: tasks.OCIRepoVolumeName}
	if len(ociRepoImages) > 0 {
		vol.VolumeSource = corev1.VolumeSource{
			Image: &corev1.ImageVolumeSource{
				Reference:  ociRepoImages[0],
				PullPolicy: corev1.PullAlways,
			},
		}
	} else {
		vol.VolumeSource = corev1.VolumeSource{
			EmptyDir: &corev1.EmptyDirVolumeSource{},
		}
	}
	return []corev1.Volume{vol}
}

func decodeAuthEntry(auth string, log logr.Logger) ([]byte, []byte) {
	if auth == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		log.Error(err, "Failed to base64-decode auth entry")
		return nil, nil
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) == 2 {
		return []byte(parts[0]), []byte(parts[1])
	}
	log.Error(nil, "Auth entry missing ':' separator after decoding")
	return nil, nil
}
