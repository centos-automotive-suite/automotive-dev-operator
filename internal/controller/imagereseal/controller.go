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

// Package imagereseal provides the controller for ImageReseal resources.
package imagereseal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/containers/image/v5/docker"
	containertypes "github.com/containers/image/v5/types"
	"github.com/go-logr/logr"
	"golang.org/x/net/http2"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	pod "github.com/tektoncd/pipeline/pkg/apis/pipeline/pod"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/imagestream"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
)

const (
	phasePending   = "Pending"
	phaseRunning   = "Running"
	phaseCompleted = "Completed"
	phaseFailed    = "Failed"
)

// imageArchInspectTimeout bounds the registry call used to auto-detect an
// image's architecture. The reseal controller runs a single worker, so a
// registry that never answers would otherwise block every other reseal job.
const imageArchInspectTimeout = 30 * time.Second

// Registry credential keys written by the build API, plus the generic keys
// commonly found in operator-managed registry secrets.
const (
	registryUsernameKey = "REGISTRY_USERNAME"
	registryPasswordKey = "REGISTRY_PASSWORD"
	registryURLKey      = "REGISTRY_URL"
	registryTokenKey    = "REGISTRY_TOKEN"
	registryAuthFileKey = "REGISTRY_AUTH_FILE_CONTENT"
	// dockerHubRegistry is the canonical host for Docker Hub references.
	dockerHubRegistry = "docker.io"
)

// isTerminalPhase reports whether phase is a terminal (finished) phase, after
// which a job no longer needs a running TaskRun/PipelineRun.
func isTerminalPhase(phase string) bool {
	return phase == phaseCompleted || phase == phaseFailed
}

// Reconciler reconciles an ImageReseal object
type Reconciler struct {
	client.Client
	// APIReader reads without the manager cache. The orphan sweep must confirm
	// an ImageReseal exists before deleting its Secret: a cached read can miss a
	// job whose Secret already reached the cache, and delete a live request's
	// Secret. Falls back to the cached client when nil.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Log       logr.Logger
	Recorder  events.EventRecorder
}

// sweepReader returns the uncached reader the orphan sweep uses for its
// ImageReseal existence check.
func (r *Reconciler) sweepReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals/finalizers,verbs=update
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=get;create;update;delete
// +kubebuilder:rbac:groups=tekton.dev,namespace=system,resources=tasks;taskruns;pipelineruns,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=secrets,verbs=get;list;watch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,namespace=system,resources=events,verbs=create;patch

// Reconcile handles reconciliation of ImageReseal resources.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	sealed := &automotivev1alpha1.ImageReseal{}
	if err := r.Get(ctx, req.NamespacedName, sealed); err != nil {
		if k8serrors.IsNotFound(err) {
			// A withdrawn or deleted job can leave transient Secrets behind
			// when the API server could not delete them. Sweep now; the
			// periodic sweep retries anything that is not cleanable yet.
			if sweepErr := r.sweepOrphanedTransientSecrets(ctx); sweepErr != nil {
				logger.Error(sweepErr, "Failed to sweep orphaned transient Secrets")
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// A deleted job needs no cleanup here: the job owns its output ImageStream,
	// so garbage collection removes its owner reference and deletes the stream
	// once the last owner is gone.

	switch sealed.Status.Phase {
	case "", phasePending:
		return r.handlePending(ctx, sealed)
	case phaseRunning:
		return r.handleRunning(ctx, sealed)
	case phaseCompleted:
		// A completed job keeps its output stream: the stream holds the published
		// image and its owner reference ties it to the job, so garbage collection
		// removes it when the job is deleted. Only retry transient-secret cleanup.
		if err := r.cleanupTransientSecrets(ctx, sealed, logger); err != nil {
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		return ctrl.Result{}, nil
	case phaseFailed:
		// Retry cleanup of any transient secrets that failed to delete, and the
		// release of the output ImageStream the job no longer needs.
		cleanupErr := r.cleanupTransientSecrets(ctx, sealed, logger)
		retryAfter, streamErr := r.releaseOutputStream(ctx, sealed, logger)
		if cleanupErr != nil || streamErr != nil {
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		// A zero retryAfter means the stream work is done; a positive one asks to
		// come back once the delete grace period has elapsed.
		return ctrl.Result{RequeueAfter: retryAfter}, nil
	default:
		logger.Info("Unknown phase", "phase", sealed.Status.Phase)
		return ctrl.Result{}, nil
	}
}

func (r *Reconciler) handlePending(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	stages := sealed.Spec.GetStages()
	if len(stages) == 0 {
		return r.updateStatus(ctx, sealed, phaseFailed, "spec.operation or spec.stages must be set")
	}
	if err := validateStages(stages); err != nil {
		return r.updateStatus(ctx, sealed, phaseFailed, err.Error())
	}
	// The API creates the job before its transient Secrets, so a just-admitted
	// job can be reconciled before they land; starting the run without them
	// would only fail at mounting the workspaces. Wait a little for them, but
	// not forever: a Secret that never arrives (the API died, or a user's ref
	// was deleted) must fail the job with a reason instead of leaving it Pending,
	// where it would also block cleanup in the namespace. A Secret under a
	// needed name that this request did not create — a leftover from a deleted
	// job of the same name, say — is never mounted: the run would read another
	// request's credentials.
	//
	// Only jobs the API admitted are gated: those carry the requester. A job
	// applied directly may name any Secret it likes, as the CRD documents, and
	// fails at the mount if the Secret is absent, as it always has. Checking
	// first also keeps a job that will never start from announcing itself and
	// claiming its output stream.
	if sealed.Annotations[labels.RequestedBy] != "" {
		missing, err := r.missingSetupSecret(ctx, sealed)
		if err != nil {
			return r.setupFailure(ctx, sealed, "check setup secrets", err)
		}
		if missing != "" {
			created := sealed.CreationTimestamp.Time
			if created.IsZero() {
				// A direct apply can lack a creation time in tests; treat it as new.
				created = time.Now()
			}
			if time.Since(created) < setupSecretWait {
				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
			return r.updateStatus(ctx, sealed, phaseFailed,
				fmt.Sprintf("setup secret %s is missing or not this job's", missing))
		}
	}

	// Claim the output stream before the run starts: reseal pods push as
	// ado-build, which can push to an ImageStream but not create one, and the
	// job becomes an owner of the stream, so Kubernetes garbage-collects it
	// once the last owning job is gone. A stream another user has taken under
	// this name since the request fails the job; anything else is transient
	// and retried.
	if err := r.ensureOutputStream(ctx, sealed); err != nil {
		if stderrors.Is(err, imagestream.ErrNotOwned) {
			return r.updateStatus(ctx, sealed, phaseFailed, err.Error())
		}
		return r.setupFailure(ctx, sealed, "claim output ImageStream", err)
	}

	// Read the OperatorConfig once and pass it down: a missing config is accepted
	// here, and reading it again later could fail the job on a lookup the first
	// read already tolerated.
	operatorConfig, err := r.resolveOperatorConfig(ctx)
	if err != nil {
		return r.setupFailure(ctx, sealed, "resolve OperatorConfig", err)
	}
	buildConfig := buildConfigFromOperatorConfig(operatorConfig)
	if err := r.ensureSealedTasks(ctx, sealed.Namespace, buildConfig); err != nil {
		return r.setupFailure(ctx, sealed, "ensure reseal tasks", err)
	}

	// Auto-detect architecture from source container image if not specified.
	// It runs only once the checks above pass, so waiting on them does not
	// re-inspect the image; a failed run create below still repeats it, since
	// the detected value is not persisted and the run params need it.
	if sealed.Spec.Architecture == "" && sealed.Spec.InputRef != "" {
		arch, err := r.detectImageArch(ctx, operatorConfig, sealed.Spec.InputRef, sealed.Namespace, sealed.Spec.SecretRef)
		if err != nil {
			logger.Info("Could not auto-detect architecture from source image, will rely on node detection", "error", err)
		} else if arch != "" {
			logger.Info("Auto-detected architecture from source image", "arch", arch)
			sealed.Spec.Architecture = arch
		}
	}

	if len(stages) == 1 {
		tr, err := r.createSealedTaskRun(ctx, sealed, stages[0], operatorConfig)
		if err != nil {
			return r.setupFailure(ctx, sealed, "create TaskRun", err)
		}
		sealed.Status.TaskRunName = tr.Name
		r.emitEventf(
			sealed,
			corev1.EventTypeNormal,
			"TaskRunCreated",
			"Sealed TaskRun created: name=%s operation=%s",
			tr.Name,
			stages[0],
		)
	} else {
		pr, err := r.createSealedPipelineRun(ctx, sealed, stages, operatorConfig)
		if err != nil {
			return r.setupFailure(ctx, sealed, "create PipelineRun", err)
		}
		sealed.Status.PipelineRunName = pr.Name
		r.emitEventf(
			sealed,
			corev1.EventTypeNormal,
			"PipelineRunCreated",
			"Sealed PipelineRun created: name=%s stages=%s",
			pr.Name,
			strings.Join(stages, ","),
		)
	}

	// Announce the job only once its run exists: setup failures above retry, and
	// announcing on every attempt would repeat the log and event.
	logger.Info("Starting reseal operation", "name", sealed.Name, "stages", stages)
	r.emitEventf(
		sealed,
		corev1.EventTypeNormal,
		"ResealRequested",
		"Reseal requested: stages=%s inputRef=%s outputRef=%s arch=%s",
		strings.Join(stages, ","),
		sealed.Spec.InputRef,
		sealed.Spec.OutputRef,
		sealed.Spec.Architecture,
	)

	sealed.Status.StartTime = &metav1.Time{Time: time.Now()}
	sealed.Status.Phase = phaseRunning
	if len(stages) == 1 {
		sealed.Status.Message = fmt.Sprintf("Running - %s started", stages[0])
	} else {
		sealed.Status.Message = fmt.Sprintf("Running - pipeline started (%s)", strings.Join(stages, ", "))
	}
	if err := r.Status().Update(ctx, sealed); err != nil {
		return ctrl.Result{}, err
	}
	action := currentResealAction(sealed)
	r.emitEventf(
		sealed,
		corev1.EventTypeNormal,
		"ResealRunning",
		"Reseal running: action=%s taskRun=%s pipelineRun=%s stages=%s",
		action,
		sealed.Status.TaskRunName,
		sealed.Status.PipelineRunName,
		strings.Join(stages, ","),
	)
	return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
}

func (r *Reconciler) handleRunning(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (ctrl.Result, error) {
	// A job that started before the operator recorded output-stream ownership
	// — upgraded in flight, say — uses its stream with no owner reference, so a
	// failed job sharing the output name could delete the stream out from
	// under it. Backfill the claim: a job that settled it (or needs no stream)
	// skips this without a call, and the run keeps going even while the
	// backfill retries.
	if err := r.ensureOutputStream(ctx, sealed); err != nil && !stderrors.Is(err, imagestream.ErrNotOwned) {
		log.FromContext(ctx).Error(err, "Failed to backfill output ImageStream claim (will retry)")
	}
	if sealed.Status.TaskRunName != "" {
		return r.handleRunningTaskRun(ctx, sealed)
	}
	if sealed.Status.PipelineRunName != "" {
		return r.handleRunningPipelineRun(ctx, sealed)
	}
	return r.updateStatus(ctx, sealed, phaseFailed, "neither TaskRunName nor PipelineRunName is set")
}

func (r *Reconciler) handleRunningTaskRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	tr := &tektonv1.TaskRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: sealed.Status.TaskRunName, Namespace: sealed.Namespace}, tr); err != nil {
		if k8serrors.IsNotFound(err) {
			cleanupErr := r.cleanupTransientSecrets(ctx, sealed, logger)
			result, err := r.updateStatus(ctx, sealed, phaseFailed, "TaskRun not found")
			if err == nil && cleanupErr != nil {
				result.RequeueAfter = 30 * time.Second
			}
			return result, err
		}
		return ctrl.Result{}, err
	}
	if !tr.IsDone() {
		action := currentResealAction(sealed)
		runningMsg := fmt.Sprintf("Running - %s in progress", action)
		if sealed.Status.Message != runningMsg {
			return r.updateStatus(ctx, sealed, phaseRunning, runningMsg)
		}
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	phase := phaseFailed
	action := currentResealAction(sealed)
	message := fmt.Sprintf("Operation %s failed", action)
	if tr.IsSuccessful() {
		phase = phaseCompleted
		message = fmt.Sprintf("Operation %s completed successfully", action)
		sealed.Status.OutputRef = sealed.Spec.OutputRef
	}
	cleanupErr := r.cleanupTransientSecrets(ctx, sealed, logger)
	sealed.Status.CompletionTime = &metav1.Time{Time: time.Now()}
	result, err := r.updateStatus(ctx, sealed, phase, message)
	if err == nil && cleanupErr != nil {
		result.RequeueAfter = 30 * time.Second
	}
	return result, err
}

func (r *Reconciler) handleRunningPipelineRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	pr := &tektonv1.PipelineRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: sealed.Status.PipelineRunName, Namespace: sealed.Namespace}, pr); err != nil {
		if k8serrors.IsNotFound(err) {
			cleanupErr := r.cleanupTransientSecrets(ctx, sealed, logger)
			result, err := r.updateStatus(ctx, sealed, phaseFailed, "PipelineRun not found")
			if err == nil && cleanupErr != nil {
				result.RequeueAfter = 30 * time.Second
			}
			return result, err
		}
		return ctrl.Result{}, err
	}
	if pr.Status.CompletionTime == nil {
		action, err := r.currentPipelineAction(ctx, sealed, pr)
		if err != nil {
			return ctrl.Result{}, err
		}
		if action == "" {
			action = currentResealAction(sealed)
		}
		runningMsg := fmt.Sprintf("Running - %s in progress", action)
		if sealed.Status.Message != runningMsg {
			return r.updateStatus(ctx, sealed, phaseRunning, runningMsg)
		}
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	phase := phaseFailed
	message := fmt.Sprintf("Pipeline failed (stages=%s)", strings.Join(sealed.Spec.GetStages(), ","))
	if isPipelineRunSuccessful(pr) {
		phase = phaseCompleted
		message = fmt.Sprintf("Pipeline completed successfully (stages=%s)", strings.Join(sealed.Spec.GetStages(), ","))
		sealed.Status.OutputRef = sealed.Spec.OutputRef
	}
	cleanupErr := r.cleanupTransientSecrets(ctx, sealed, logger)
	sealed.Status.CompletionTime = &metav1.Time{Time: time.Now()}
	result, err := r.updateStatus(ctx, sealed, phase, message)
	if err == nil && cleanupErr != nil {
		result.RequeueAfter = 30 * time.Second
	}
	return result, err
}

const sealedManagedByLabel = "app.kubernetes.io/managed-by"

func (r *Reconciler) ensureSealedTasks(ctx context.Context, namespace string, buildConfig *tasks.BuildConfig) error {
	for _, op := range tasks.SealedOperationNames {
		task := tasks.GenerateSealedTaskForOperation(namespace, op, buildConfig)
		if err := r.ensureSealedTask(ctx, task); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) ensureSealedTask(ctx context.Context, task *tektonv1.Task) error {
	existing := &tektonv1.Task{}
	if err := r.Get(ctx, client.ObjectKey{Name: task.Name, Namespace: task.Namespace}, existing); err != nil {
		if k8serrors.IsNotFound(err) {
			return r.Create(ctx, task)
		}
		return err
	}
	expectedManagedBy := task.Labels[sealedManagedByLabel]
	managedBy, managed := existing.Labels[sealedManagedByLabel]
	if !managed {
		return fmt.Errorf("task %s missing %s label; refusing to update", existing.Name, sealedManagedByLabel)
	}
	if managedBy != expectedManagedBy {
		return fmt.Errorf("task %s is managed by %q; refusing to update (expected %q)", existing.Name, managedBy, expectedManagedBy)
	}
	existing.Spec = task.Spec
	return r.Update(ctx, existing)
}

// errRunBeingRemoved marks an existing run that is on its way out. Waiting for
// it clears by itself, so setupErrorRetryable retries it.
var errRunBeingRemoved = stderrors.New("still being removed")

// checkExistingRun decides whether a run found under the job's name can be
// adopted. The job's own run is adopted: its create landed but the response was
// lost. A run being deleted, or one owned by an earlier job of the same name
// (deleted and recreated before garbage collection caught up), is waited for.
// Any other run must not stand in, since the job would report that run's outcome
// as its own.
func checkExistingRun(kind string, obj metav1.Object, job *automotivev1alpha1.ImageReseal) error {
	if obj.GetDeletionTimestamp() != nil {
		return fmt.Errorf("the %s %s is being deleted: %w", kind, obj.GetName(), errRunBeingRemoved)
	}
	earlierJob := false
	for _, ref := range obj.GetOwnerReferences() {
		if ref.UID == job.UID {
			return nil
		}
		if ref.Kind == "ImageReseal" && ref.Name == job.Name {
			earlierJob = true
		}
	}
	if earlierJob {
		return fmt.Errorf("the %s %s belongs to an earlier job named %s and is %w",
			kind, obj.GetName(), job.Name, errRunBeingRemoved)
	}
	return fmt.Errorf("the %s %s already exists and is not owned by this job", kind, obj.GetName())
}

func (r *Reconciler) createSealedTaskRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, operation string, operatorConfig *automotivev1alpha1.OperatorConfig) (*tektonv1.TaskRun, error) {
	taskRunName := sealed.Name
	existingTR := &tektonv1.TaskRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: taskRunName, Namespace: sealed.Namespace}, existingTR); err == nil {
		if err := checkExistingRun("TaskRun", existingTR, sealed); err != nil {
			return nil, err
		}
		return existingTR, nil
	} else if !k8serrors.IsNotFound(err) {
		return nil, err
	}

	workspaces := []tektonv1.WorkspaceBinding{
		{Name: "shared", EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}
	if sealed.Spec.SecretRef != "" {
		workspaces = append(workspaces, tektonv1.WorkspaceBinding{
			Name:   "registry-auth",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.SecretRef},
		})
	}
	if sealed.Spec.KeySecretRef != "" {
		workspaces = append(workspaces, tektonv1.WorkspaceBinding{
			Name:   "sealing-key",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.KeySecretRef},
		})
	}
	if sealed.Spec.KeyPasswordSecretRef != "" {
		workspaces = append(workspaces, tektonv1.WorkspaceBinding{
			Name:   "sealing-key-password",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.KeyPasswordSecretRef},
		})
	}

	signedRef := ""
	if operation == "inject-signed" {
		signedRef = sealed.Spec.SignedRef
	}

	params := []tektonv1.Param{
		{Name: "input-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.InputRef}},
		{Name: "output-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.OutputRef}},
		{Name: "signed-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: signedRef}},
		{Name: "aib-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.GetAIBImage()}},
		{Name: "builder-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.BuilderImage}},
		{Name: "architecture", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.Architecture}},
		{Name: "insecure-registry", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: insecureRegistryValue(operatorConfig)}},
	}

	trSpec := tektonv1.TaskRunSpec{
		TaskRef:            &tektonv1.TaskRef{Name: tasks.SealedTaskName(operation)},
		Params:             params,
		Workspaces:         workspaces,
		ServiceAccountName: automotivev1alpha1.BuildServiceAccountName,
	}
	if nodeArch := archToNodeArch(sealed.Spec.Architecture); nodeArch != "" {
		trSpec.PodTemplate = &pod.Template{
			NodeSelector: map[string]string{corev1.LabelArchStable: nodeArch},
		}
	}
	tr := &tektonv1.TaskRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:      taskRunName,
			Namespace: sealed.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":                "automotive-dev-operator",
				tasks.SealedTaskRunLabel:                      sealed.Name,
				"automotive.sdv.cloud.redhat.com/imagereseal": sealed.Name,
			},
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal", Name: sealed.Name, UID: sealed.UID, Controller: new(true)},
			},
		},
		Spec: trSpec,
	}
	if err := r.Create(ctx, tr); err != nil {
		return nil, err
	}
	return tr, nil
}

func (r *Reconciler) createSealedPipelineRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, stages []string, operatorConfig *automotivev1alpha1.OperatorConfig) (*tektonv1.PipelineRun, error) {
	prName := sealed.Name
	existing := &tektonv1.PipelineRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: prName, Namespace: sealed.Namespace}, existing); err == nil {
		if err := checkExistingRun("PipelineRun", existing, sealed); err != nil {
			return nil, err
		}
		return existing, nil
	} else if !k8serrors.IsNotFound(err) {
		return nil, err
	}

	workspaces := []tektonv1.WorkspaceBinding{
		{Name: "shared", EmptyDir: &corev1.EmptyDirVolumeSource{}},
		{Name: "registry-auth", EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}
	if sealed.Spec.SecretRef != "" {
		workspaces[1] = tektonv1.WorkspaceBinding{
			Name:   "registry-auth",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.SecretRef},
		}
	}
	if sealed.Spec.KeySecretRef != "" {
		workspaces = append(workspaces, tektonv1.WorkspaceBinding{
			Name:   "sealing-key",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.KeySecretRef},
		})
	}
	if sealed.Spec.KeyPasswordSecretRef != "" {
		workspaces = append(workspaces, tektonv1.WorkspaceBinding{
			Name:   "sealing-key-password",
			Secret: &corev1.SecretVolumeSource{SecretName: sealed.Spec.KeyPasswordSecretRef},
		})
	}
	pipelineWorkspaceRefs := []tektonv1.WorkspacePipelineTaskBinding{
		{Name: "shared", Workspace: "shared"},
		{Name: "registry-auth", Workspace: "registry-auth"},
	}
	if sealed.Spec.KeySecretRef != "" {
		pipelineWorkspaceRefs = append(pipelineWorkspaceRefs, tektonv1.WorkspacePipelineTaskBinding{Name: "sealing-key", Workspace: "sealing-key"})
	}
	if sealed.Spec.KeyPasswordSecretRef != "" {
		pipelineWorkspaceRefs = append(pipelineWorkspaceRefs, tektonv1.WorkspacePipelineTaskBinding{Name: "sealing-key-password", Workspace: "sealing-key-password"})
	}

	insecureRegistry := insecureRegistryValue(operatorConfig)

	pipelineTasks := make([]tektonv1.PipelineTask, 0, len(stages))
	for i, op := range stages {
		pt := tektonv1.PipelineTask{
			Name:     fmt.Sprintf("stage-%d", i),
			TaskRef:  &tektonv1.TaskRef{Name: tasks.SealedTaskName(op)},
			Params:   nil,
			RunAfter: nil,
		}
		if i > 0 {
			pt.RunAfter = []string{fmt.Sprintf("stage-%d", i-1)}
		}
		inputRef := ""
		if i == 0 {
			inputRef = sealed.Spec.InputRef
		}
		outputRef := ""
		if i == len(stages)-1 {
			outputRef = sealed.Spec.OutputRef
		}
		signedRef := ""
		if op == "inject-signed" {
			signedRef = sealed.Spec.SignedRef
		}
		pt.Params = []tektonv1.Param{
			{Name: "input-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: inputRef}},
			{Name: "output-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: outputRef}},
			{Name: "signed-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: signedRef}},
			{Name: "aib-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.GetAIBImage()}},
			{Name: "builder-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.BuilderImage}},
			{Name: "architecture", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.Architecture}},
			{Name: "insecure-registry", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: insecureRegistry}},
		}
		pt.Workspaces = pipelineWorkspaceRefs
		pipelineTasks = append(pipelineTasks, pt)
	}

	prWorkspaces := []tektonv1.PipelineWorkspaceDeclaration{{Name: "shared"}, {Name: "registry-auth"}}
	if sealed.Spec.KeySecretRef != "" {
		prWorkspaces = append(prWorkspaces, tektonv1.PipelineWorkspaceDeclaration{Name: "sealing-key"})
	}
	if sealed.Spec.KeyPasswordSecretRef != "" {
		prWorkspaces = append(prWorkspaces, tektonv1.PipelineWorkspaceDeclaration{Name: "sealing-key-password"})
	}

	prSpec := tektonv1.PipelineRunSpec{
		PipelineSpec: &tektonv1.PipelineSpec{
			Workspaces: prWorkspaces,
			Tasks:      pipelineTasks,
		},
		Workspaces: workspaces,
		TaskRunTemplate: tektonv1.PipelineTaskRunTemplate{
			ServiceAccountName: automotivev1alpha1.BuildServiceAccountName,
		},
	}
	if nodeArch := archToNodeArch(sealed.Spec.Architecture); nodeArch != "" {
		prSpec.TaskRunTemplate.PodTemplate = &pod.Template{
			NodeSelector: map[string]string{corev1.LabelArchStable: nodeArch},
		}
	}
	pr := &tektonv1.PipelineRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:      prName,
			Namespace: sealed.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":                "automotive-dev-operator",
				"automotive.sdv.cloud.redhat.com/imagereseal": sealed.Name,
			},
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal", Name: sealed.Name, UID: sealed.UID, Controller: new(true)},
			},
		},
		Spec: prSpec,
	}
	if err := r.Create(ctx, pr); err != nil {
		return nil, err
	}
	return pr, nil
}

// archToNodeArch maps ImageReseal.Spec.Architecture to Kubernetes node label (kubernetes.io/arch).
// Returns empty string for unrecognized architectures so callers can skip node selection.
func archToNodeArch(arch string) string {
	normalized := controllerutils.NormalizeArchToK8s(arch)
	if normalized == arch && normalized != "amd64" && normalized != "arm64" {
		return ""
	}
	return normalized
}

// validateStages checks that every entry in stages is a known sealed operation.
func validateStages(stages []string) error {
	valid := make(map[string]bool, len(tasks.SealedOperationNames))
	for _, op := range tasks.SealedOperationNames {
		valid[op] = true
	}
	for _, s := range stages {
		if !valid[s] {
			return fmt.Errorf("invalid operation %q; must be one of %v", s, tasks.SealedOperationNames)
		}
	}
	return nil
}

func isPipelineRunSuccessful(pr *tektonv1.PipelineRun) bool {
	for _, c := range pr.Status.Conditions {
		if c.Type == "Succeeded" {
			return c.Status == "True"
		}
	}
	return false
}

func (r *Reconciler) updateStatus(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, phase, message string) (ctrl.Result, error) {
	oldPhase := sealed.Status.Phase
	oldMessage := sealed.Status.Message
	sealed.Status.Phase = phase
	sealed.Status.Message = message
	// A terminal phase reached here is often a failure detected without a run
	// finishing (a missing TaskRun, say), so no CompletionTime was set. Stamp it
	// now: the stream delete grace period is measured from it, and falling back
	// to the creation time would skip the grace for a long-running job.
	if isTerminalPhase(phase) && sealed.Status.CompletionTime == nil {
		sealed.Status.CompletionTime = &metav1.Time{Time: time.Now()}
	}
	if err := r.Status().Update(ctx, sealed); err != nil {
		return ctrl.Result{}, err
	}
	if oldPhase != phase || oldMessage != message {
		r.emitEventf(
			sealed,
			eventTypeForResealPhase(phase),
			"PhaseChanged",
			"Phase transitioned: %s -> %s, message=%s",
			oldPhase,
			phase,
			message,
		)
		r.emitResealLifecycleEvent(sealed, oldPhase, phase, message)
	}
	return ctrl.Result{}, nil
}

func (r *Reconciler) emitResealLifecycleEvent(
	sealed *automotivev1alpha1.ImageReseal,
	oldPhase, newPhase, message string,
) {
	action := currentResealAction(sealed)
	switch newPhase {
	case phaseRunning:
		reason := "ResealStarted"
		if oldPhase == phaseRunning {
			reason = "ResealRunning"
		}
		r.emitEventf(
			sealed,
			corev1.EventTypeNormal,
			reason,
			"Reseal running: action=%s taskRun=%s pipelineRun=%s message=%s",
			action,
			sealed.Status.TaskRunName,
			sealed.Status.PipelineRunName,
			message,
		)
	case phaseCompleted:
		r.emitEventf(
			sealed,
			corev1.EventTypeNormal,
			"ResealCompleted",
			"Reseal completed: action=%s outputRef=%s message=%s",
			action,
			sealed.Status.OutputRef,
			message,
		)
	case phaseFailed:
		r.emitEventf(
			sealed,
			corev1.EventTypeWarning,
			"ResealFailed",
			"Reseal failed: action=%s taskRun=%s pipelineRun=%s message=%s",
			action,
			sealed.Status.TaskRunName,
			sealed.Status.PipelineRunName,
			message,
		)
	}
}

func currentResealAction(sealed *automotivev1alpha1.ImageReseal) string {
	stages := sealed.Spec.GetStages()
	if len(stages) == 0 {
		return "unknown"
	}
	if sealed.Status.TaskRunName != "" && len(stages) == 1 {
		return stages[0]
	}
	if strings.HasPrefix(sealed.Status.Message, "Running - ") && strings.HasSuffix(sealed.Status.Message, " in progress") {
		msg := strings.TrimPrefix(sealed.Status.Message, "Running - ")
		msg = strings.TrimSuffix(msg, " in progress")
		if strings.TrimSpace(msg) != "" {
			return msg
		}
	}
	return stages[0]
}

func (r *Reconciler) currentPipelineAction(
	ctx context.Context,
	sealed *automotivev1alpha1.ImageReseal,
	pr *tektonv1.PipelineRun,
) (string, error) {
	stages := sealed.Spec.GetStages()
	if len(stages) == 0 {
		return "", nil
	}
	taskRuns := &tektonv1.TaskRunList{}
	if err := r.List(ctx, taskRuns,
		client.InNamespace(sealed.Namespace),
		client.MatchingLabels{"tekton.dev/pipelineRun": pr.Name},
	); err != nil {
		return "", err
	}
	for _, tr := range taskRuns.Items {
		if tr.IsDone() {
			continue
		}
		taskName := tr.Labels["tekton.dev/pipelineTask"]
		if idx := pipelineTaskStageIndex(taskName); idx >= 0 && idx < len(stages) {
			return stages[idx], nil
		}
	}
	return "", nil
}

func pipelineTaskStageIndex(taskName string) int {
	if !strings.HasPrefix(taskName, "stage-") {
		return -1
	}
	stageNumber := strings.TrimPrefix(taskName, "stage-")
	idx, err := strconv.Atoi(stageNumber)
	if err != nil {
		return -1
	}
	return idx
}

func eventTypeForResealPhase(phase string) string {
	if phase == phaseFailed {
		return corev1.EventTypeWarning
	}
	return corev1.EventTypeNormal
}

func (r *Reconciler) emitEventf(
	sealed *automotivev1alpha1.ImageReseal,
	eventType, reason, messageFmt string,
	args ...any,
) {
	if r.Recorder == nil || sealed == nil {
		return
	}
	r.Recorder.Eventf(sealed, nil, eventType, reason, reason, messageFmt, args...)
}

// outputStreamDeleteGrace is how long after a reseal job fails the controller
// waits before deleting its output stream. The internal registry records a push
// in status.tags only after it processes the push, so an image uploaded just
// before the job failed may not yet be visible when the controller first sees
// the failure. Waiting out the grace lets it settle before the delete decision.
const outputStreamDeleteGrace = 30 * time.Second

const (
	// outputStreamClaimAnnotation records the state of a job's claim on its
	// output ImageStream: claimed once the job owns the stream, or rejected
	// once the stream proved to be another user's and no retry can change
	// that. A running job with no recorded state may predate the claim logic
	// (upgraded in flight, or applied directly), so its reconcile backfills
	// the claim. A recorded rejection is re-reported on every later call, so a
	// caller whose reaction to it failed to persist (the Failed phase, say)
	// sees it again rather than skipping the check.
	outputStreamClaimAnnotation = "automotive.sdv.cloud.redhat.com/output-stream-claim"
	claimStateClaimed           = "claimed"
	claimStateRejected          = "rejected"
)

// ensureOutputStream claims the job's output ImageStream: it creates the stream
// for the user that requested the job, with the job among its owner references,
// or adds the job to the stream an earlier job of the same output left behind.
// Jobs applied directly carry no requesting user and claim nothing; the stream
// their push needs is then one the API already created. A settled claim or
// rejection is recorded on the job so a running job does not redo the check on
// every reconcile; any other error is left for the caller to retry.
func (r *Reconciler) ensureOutputStream(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) error {
	switch sealed.Annotations[outputStreamClaimAnnotation] {
	case claimStateClaimed:
		return nil
	case claimStateRejected:
		return fmt.Errorf("%w: ImageStream %s", imagestream.ErrNotOwned,
			imagestream.NameFromRef(sealed.Spec.OutputRef, sealed.Namespace))
	}
	name := imagestream.NameFromRef(sealed.Spec.OutputRef, sealed.Namespace)
	if name == "" {
		return nil
	}
	requestedBy := sealed.Annotations[labels.RequestedBy]
	if requestedBy == "" {
		return nil
	}
	owner := metav1.OwnerReference{
		APIVersion: automotivev1alpha1.GroupVersion.String(),
		Kind:       "ImageReseal",
		Name:       sealed.Name,
		UID:        sealed.UID,
	}
	if err := imagestream.EnsureOwned(ctx, r.Client, sealed.Namespace, name, requestedBy, owner); err != nil {
		if !stderrors.Is(err, imagestream.ErrNotOwned) {
			return err
		}
		// Record the rejection so a later reconcile re-reports it instead of
		// skipping the check. Failing to record it is harmless: the caller
		// still sees the rejection, and the next attempt records it again.
		if markErr := r.markOutputStreamClaim(ctx, sealed, claimStateRejected); markErr != nil {
			return fmt.Errorf("%w (also failed to record the rejection: %v)", err, markErr)
		}
		return err
	}
	return r.markOutputStreamClaim(ctx, sealed, claimStateClaimed)
}

// markOutputStreamClaim records the claim state on the job. Patch returns the
// updated object, so writes that follow with it (the phase transition below,
// say) carry the current resource version.
func (r *Reconciler) markOutputStreamClaim(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, state string) error {
	original := sealed.DeepCopy()
	if sealed.Annotations == nil {
		sealed.Annotations = map[string]string{}
	}
	sealed.Annotations[outputStreamClaimAnnotation] = state
	if err := r.Patch(ctx, sealed, client.MergeFrom(original)); err != nil {
		return fmt.Errorf("record output stream claim state: %w", err)
	}
	return nil
}

// setupSecretWait is how long a job waits for its setup Secrets before failing.
// The API creates the transient ones right after the job, so this only elapses
// when they will never arrive.
const setupSecretWait = 2 * time.Minute

// missingSetupSecret returns the name of the first setup Secret the job cannot
// use, or "" when all are ready. A Secret the job may not mount counts as
// unusable: the registry-auth Secret is always one the API creates for the job
// (the request cannot supply it), and any transient Secret labelled for a
// different job is another request's, whatever name it sits under.
func (r *Reconciler) missingSetupSecret(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (string, error) {
	for _, ref := range []struct {
		name       string
		mustBeOurs bool
	}{
		{sealed.Spec.SecretRef, true},
		{sealed.Spec.KeySecretRef, false},
		{sealed.Spec.KeyPasswordSecretRef, false},
	} {
		if ref.name == "" {
			continue
		}
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Name: ref.name, Namespace: sealed.Namespace}, secret); err != nil {
			if k8serrors.IsNotFound(err) {
				return ref.name, nil
			}
			return "", err
		}
		if !setupSecretUsable(secret, sealed, ref.mustBeOurs) {
			return ref.name, nil
		}
	}
	return "", nil
}

// setupSecretUsable reports whether the job may mount the Secret. A transient
// Secret belongs to the job its owner reference names, and only that job may
// use it: the label carries just the job's name, which an earlier job of the
// same name would share, but the owner reference carries the UID. With
// mustBeOurs the Secret has to be this job's transient Secret, since the API
// always creates the registry-auth one. A Secret without the transient label
// was supplied by the requester and is used as-is.
func setupSecretUsable(secret *corev1.Secret, sealed *automotivev1alpha1.ImageReseal, mustBeOurs bool) bool {
	if secret.Labels[labels.Transient] != labels.ValueTrue {
		return !mustBeOurs
	}
	for _, ref := range secret.OwnerReferences {
		if ref.UID == sealed.UID {
			return true
		}
	}
	return false
}

// releaseOutputStream releases a failed job's output ImageStream: it drops the
// job's owner reference and, once no other job owns the stream and nothing was
// published, deletes it; a shared stream (another owner) or a published one is
// kept. It is called only for a failed job — a completed job keeps its output,
// since the stream holds the published image and its owner reference ties its
// lifetime to the job. It returns a positive duration when the caller should
// requeue to retry the delete after the grace period.
func (r *Reconciler) releaseOutputStream(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, log logr.Logger) (time.Duration, error) {
	name := imagestream.NameFromRef(sealed.Spec.OutputRef, sealed.Namespace)
	if name == "" {
		return 0, nil
	}
	// Wait out the grace period since the job settled before releasing: a push
	// landing just before the failure reaches status.tags only after the registry
	// processes it. Every terminal transition stamps CompletionTime; a job failed
	// by an older operator version, or one written directly, may lack it, so fall
	// back to the creation time rather than dereferencing nil.
	settled := sealed.CreationTimestamp.Time
	if sealed.Status.CompletionTime != nil {
		settled = sealed.Status.CompletionTime.Time
	}
	if remaining := outputStreamDeleteGrace - time.Since(settled); remaining > 0 {
		return remaining, nil
	}
	if err := imagestream.ReleaseOwnerAndDeleteIfUnused(ctx, r.Client, sealed.Namespace, name, sealed.UID); err != nil {
		log.Error(err, "Failed to release output ImageStream (will retry)", "imagestream", name)
		return 0, err
	}
	return 0, nil
}

// cleanupTransientSecrets attempts to delete all transient secrets for a
// sealed operation. Returns an error if any read or deletion failed so the
// caller can schedule a retry.
func (r *Reconciler) cleanupTransientSecrets(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, log logr.Logger) error {
	var firstErr error
	for _, ref := range []struct {
		name       string
		secretType string
	}{
		{sealed.Spec.SecretRef, "registry auth"},
		{sealed.Spec.KeySecretRef, "seal key"},
		{sealed.Spec.KeyPasswordSecretRef, "seal key password"},
	} {
		if ref.name == "" {
			continue
		}
		secret, err := r.transientSecret(ctx, sealed.Namespace, ref.name)
		if err != nil {
			log.Error(err, "Failed to read "+ref.secretType+" secret (will retry)", "secret", ref.name)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if secret == nil {
			log.V(1).Info("Skipping deletion of user-provided secret", "secret", ref.name, "type", ref.secretType)
			continue
		}
		if !transientSecretOwnedBy(secret, sealed) {
			// Another job's transient Secret, named by this job's spec (a
			// keySecretRef pointing at it, say). Its own job cleans it up.
			log.Info("Skipping deletion of another job's transient secret", "secret", ref.name, "type", ref.secretType)
			continue
		}
		if err := r.deleteSecret(ctx, secret, ref.secretType, log); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// transientSecretOwnedBy reports whether a transient Secret belongs to the job,
// so the job's cleanup may delete it. An owner reference is authoritative: only
// the job whose UID it names owns the Secret. A Secret without one (the API
// could not set it) belongs to the job its label names; no other job of that
// name can exist while this one does.
func transientSecretOwnedBy(secret *corev1.Secret, sealed *automotivev1alpha1.ImageReseal) bool {
	if len(secret.OwnerReferences) == 0 {
		return secret.Labels[labels.ImageReseal] == sealed.Name
	}
	for _, ref := range secret.OwnerReferences {
		if ref.UID == sealed.UID {
			return true
		}
	}
	return false
}

// transientSecret returns the named Secret if the API server created it for a
// sealed operation. It returns nil, nil for an absent or user-provided Secret.
func (r *Reconciler) transientSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, secret); err != nil {
		if k8serrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if secret.Labels[labels.Transient] != labels.ValueTrue {
		return nil, nil
	}
	return secret, nil
}

// setupWaitInterval is how long a job waits for the Tekton APIs before looking
// again. Tekton is a prerequisite, so it is normally present; when it is not, a
// job waits visibly instead of failing or backing off indefinitely.
const setupWaitInterval = 30 * time.Second

// setupRetryDeadline bounds how long a job retries transient setup errors,
// measured from its creation. Past it the job fails with the last error, so an
// error that never clears (a broken admission webhook, say) is surfaced instead
// of leaving the job Pending forever.
const setupRetryDeadline = 30 * time.Minute

// setupFailure turns a failure while preparing a job's run into a reconcile
// outcome. Missing Tekton APIs wait visibly for a fixed interval; errors a retry
// can clear are returned so the reconcile backs off and tries again; anything
// else fails the job, so a problem no retry can fix is visible instead of
// retried forever.
func (r *Reconciler) setupFailure(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, what string, err error) (ctrl.Result, error) {
	// Tekton is absent when its API is not served; the operator's own client
	// always registers the Tekton types.
	if apimeta.IsNoMatchError(err) {
		log.FromContext(ctx).Info("Waiting for Tekton Pipelines to be installed", "name", sealed.Name, "error", err.Error())
		if statusErr := r.setPendingMessage(ctx, sealed, "Waiting for Tekton Pipelines to be installed"); statusErr != nil {
			return ctrl.Result{}, statusErr
		}
		return ctrl.Result{RequeueAfter: setupWaitInterval}, nil
	}
	if setupErrorRetryable(err) {
		// An error that has not cleared by the deadline is unlikely to; fail the
		// job with it rather than leave it Pending forever.
		if setupDeadlinePassed(sealed) {
			return r.updateStatus(ctx, sealed, phaseFailed,
				fmt.Sprintf("%s kept failing for over %s: %v", what, setupRetryDeadline, err))
		}
		// The backoff can grow to many minutes, so say what is being retried
		// instead of leaving the job with no phase and no message. The message
		// leaves out the error text, which varies between attempts: each changed
		// message is a status write whose watch event would requeue the job at
		// once and skip the backoff. The returned error carries the detail, and
		// controller-runtime logs it.
		if statusErr := r.setPendingMessage(ctx, sealed, what+" failed, retrying"); statusErr != nil {
			return ctrl.Result{}, statusErr
		}
		return ctrl.Result{}, fmt.Errorf("%s: %w", what, err)
	}
	return r.updateStatus(ctx, sealed, phaseFailed, fmt.Sprintf("%s: %v", what, err))
}

// setPendingMessage records a Pending phase and message, writing the status only
// when either changed. An unchanged retry writes nothing, so it raises no watch
// event and the reconcile backoff applies.
func (r *Reconciler) setPendingMessage(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, message string) error {
	if sealed.Status.Phase == phasePending && sealed.Status.Message == message {
		return nil
	}
	_, err := r.updateStatus(ctx, sealed, phasePending, message)
	return err
}

// setupDeadlinePassed reports whether the job has been setting up for longer
// than setupRetryDeadline. A job with no creation time has no deadline.
func setupDeadlinePassed(sealed *automotivev1alpha1.ImageReseal) bool {
	created := sealed.CreationTimestamp
	return !created.IsZero() && time.Since(created.Time) > setupRetryDeadline
}

// setupErrorRetryable reports whether a setup failure can clear on retry: the
// API server was busy, a write conflicted, or a resource vanished underneath
// the job. A refusal or a rejected value is not retried.
func setupErrorRetryable(err error) bool {
	switch {
	case k8serrors.IsConflict(err), k8serrors.IsServerTimeout(err), k8serrors.IsTimeout(err),
		k8serrors.IsTooManyRequests(err), k8serrors.IsServiceUnavailable(err),
		k8serrors.IsInternalError(err), k8serrors.IsUnexpectedServerError(err),
		k8serrors.IsAlreadyExists(err), k8serrors.IsNotFound(err),
		stderrors.Is(err, errRunBeingRemoved):
		return true
	}
	if _, ok := stderrors.AsType[net.Error](err); ok {
		return true
	}
	// A response cut short is a dropped connection, not a refusal: the server may
	// have carried the write out. The next reconcile finds what landed. client-go
	// surfaces an interrupted HTTP/2 stream as a StreamError, which is neither a
	// net.Error nor an EOF.
	if stderrors.Is(err, io.ErrUnexpectedEOF) || stderrors.Is(err, io.EOF) {
		return true
	}
	if _, ok := stderrors.AsType[http2.StreamError](err); ok {
		return true
	}
	return stderrors.Is(err, context.DeadlineExceeded)
}

// resolveOperatorConfig reads the cluster OperatorConfig once per reconcile. A
// missing config is not an error — the caller falls back to defaults — but any
// other read failure is returned so the reconcile retries instead of failing the
// job for good.
func (r *Reconciler) resolveOperatorConfig(ctx context.Context) (*automotivev1alpha1.OperatorConfig, error) {
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, client.ObjectKey{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil {
		if k8serrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetch OperatorConfig: %w", err)
	}
	return operatorConfig, nil
}

// buildConfigFromOperatorConfig derives the task-generation defaults from the
// OperatorConfig. A nil config (none installed) yields an empty config.
func buildConfigFromOperatorConfig(operatorConfig *automotivev1alpha1.OperatorConfig) *tasks.BuildConfig {
	bc := &tasks.BuildConfig{}
	if operatorConfig == nil {
		return bc
	}
	bc.AutomotiveImageBuilderImage = operatorConfig.Spec.GetImages().GetAutomotiveImageBuilderImage()
	if operatorConfig.Spec.OSBuilds != nil {
		controllerutils.ApplyTrustedCABundleFromOSBuilds(bc, operatorConfig.Spec.OSBuilds)
	}
	return bc
}

// insecureRegistryValue reports the OperatorConfig's insecure-registry setting.
func insecureRegistryValue(operatorConfig *automotivev1alpha1.OperatorConfig) string {
	return fmt.Sprintf("%t", operatorConfig != nil && operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.InsecureRegistry)
}

// deleteSecret deletes the given Secret, pinned to the UID it was read with so
// a Secret recreated under the same name by a new request is left alone.
func (r *Reconciler) deleteSecret(ctx context.Context, secret *corev1.Secret, secretType string, log logr.Logger) error {
	err := r.Delete(ctx, secret, client.Preconditions{UID: &secret.UID})
	if err == nil {
		log.Info("Deleted "+secretType+" secret", "secret", secret.Name)
		return nil
	}
	if k8serrors.IsNotFound(err) {
		return nil
	}
	if k8serrors.IsConflict(err) {
		// The name was reused by a newer request between the read and the
		// delete; the replacement is not this job's to remove.
		log.V(1).Info(secretType+" secret was replaced before the delete; leaving it", "secret", secret.Name)
		return nil
	}
	log.Error(err, "Failed to delete "+secretType+" secret (will retry)", "secret", secret.Name)
	return err
}

// detectImageArch inspects a container image and returns its architecture (e.g. "amd64", "arm64").
//
// TLS verification is skipped only when OperatorConfig enables insecureRegistry,
// the configured trusted CA bundle is added to the trust store, and credentials
// are taken from SecretRef when available. The inspection is bounded by
// imageArchInspectTimeout so a hanging registry cannot block the controller's
// single worker.
func (r *Reconciler) detectImageArch(
	ctx context.Context,
	operatorConfig *automotivev1alpha1.OperatorConfig,
	imageRef, namespace, secretRef string,
) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, imageArchInspectTimeout)
	defer cancel()

	insecure := operatorConfig != nil && operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.InsecureRegistry

	// Mirror the CA trust the reseal tasks mount, so a registry trusted by a
	// build is also reachable from detection.
	certDir, cleanupCA, err := r.trustedCABundleDir(ctx, namespace, operatorConfig)
	if err != nil {
		log.FromContext(ctx).Info(
			"Could not load trusted CA bundle for architecture detection, using the system trust store",
			"error", err,
		)
		certDir = ""
	}
	defer cleanupCA()

	var auth *containertypes.DockerAuthConfig
	if secretRef != "" {
		auth, err = r.readRegistryAuth(ctx, namespace, secretRef, imageRef)
		if err != nil {
			// Detection can still work for public images; log and try anonymously.
			log.FromContext(ctx).Info(
				"Could not read registry credentials for architecture detection, trying anonymous access",
				"secret", secretRef,
				"error", err,
			)
			auth = nil
		}
	}

	ref, err := docker.ParseReference("//" + imageRef)
	if err != nil {
		return "", fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}

	img, err := ref.NewImage(ctx, newDetectionSystemContext(insecure, auth, certDir))
	if err != nil {
		return "", fmt.Errorf("open image %q: %w", imageRef, err)
	}
	defer func() { _ = img.Close() }()

	info, err := img.Inspect(ctx)
	if err != nil {
		return "", fmt.Errorf("inspect image %q: %w", imageRef, err)
	}
	return info.Architecture, nil
}

// newDetectionSystemContext builds the containers/image context for architecture
// detection. TLS verification is skipped only when the cluster opted in, and
// certDir, when set, adds the configured CA to the trust store.
func newDetectionSystemContext(insecure bool, auth *containertypes.DockerAuthConfig, certDir string) *containertypes.SystemContext {
	sysCtx := &containertypes.SystemContext{
		// Set explicitly so an insecure entry in registries.conf cannot
		// override the cluster's choice: only insecureRegistry may skip TLS.
		DockerInsecureSkipTLSVerify: containertypes.OptionalBoolFalse,
	}
	if insecure {
		sysCtx.DockerInsecureSkipTLSVerify = containertypes.OptionalBoolTrue
	}
	if auth != nil {
		sysCtx.DockerAuthConfig = auth
	}
	if certDir != "" {
		sysCtx.DockerCertPath = certDir
	}
	return sysCtx
}

// serviceCABundlePath is where OpenShift mounts the service CA into pods. The
// internal image registry's serving certificate is signed by it. It is a
// variable so tests can substitute a file.
var serviceCABundlePath = "/var/run/secrets/kubernetes.io/serviceaccount/service-ca.crt"

// trustedCABundleDir materializes the CAs used for detection — the trusted CA
// bundle configured in OperatorConfig and the service CA the internal registry
// is signed by — into a temporary directory containers/image can use. It falls
// back to the default (optional) config map the tasks mount. The returned
// cleanup must always be called.
func (r *Reconciler) trustedCABundleDir(
	ctx context.Context,
	namespace string,
	operatorConfig *automotivev1alpha1.OperatorConfig,
) (string, func(), error) {
	noop := func() {}

	kind := "ConfigMap"
	name := tasks.DefaultTrustedCABundleConfigMap
	optional := true
	if operatorConfig != nil && operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.Certificates != nil {
		if ref := operatorConfig.Spec.OSBuilds.Certificates.TrustedCABundle; ref != nil {
			kind = ref.Kind
			name = ref.Name
			optional = false
		}
	}

	var bundle []byte
	if name != "" {
		configured, err := r.readCABundle(ctx, namespace, kind, name, optional)
		if err != nil {
			return "", noop, err
		}
		bundle = append(bundle, configured...)
	}
	bundle = append(bundle, serviceCABundle()...)
	if len(bundle) == 0 {
		return "", noop, nil
	}

	dir, err := os.MkdirTemp("", "imagereseal-ca-")
	if err != nil {
		return "", noop, fmt.Errorf("create CA directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), bundle, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, fmt.Errorf("write CA bundle: %w", err)
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// serviceCABundle returns the mounted service CA, or nil when it is absent (for
// example outside OpenShift).
func serviceCABundle() []byte {
	bundle, err := os.ReadFile(serviceCABundlePath)
	if err != nil {
		return nil
	}
	return bundle
}

func (r *Reconciler) readCABundle(ctx context.Context, namespace, kind, name string, optional bool) ([]byte, error) {
	key := client.ObjectKey{Name: name, Namespace: namespace}

	var data map[string][]byte
	if strings.EqualFold(kind, "Secret") {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, key, secret); err != nil {
			if optional && k8serrors.IsNotFound(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("read trusted CA secret %q: %w", name, err)
		}
		data = secret.Data
	} else {
		configMap := &corev1.ConfigMap{}
		if err := r.Get(ctx, key, configMap); err != nil {
			if optional && k8serrors.IsNotFound(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("read trusted CA configmap %q: %w", name, err)
		}
		data = make(map[string][]byte, len(configMap.Data)+len(configMap.BinaryData))
		for k, v := range configMap.Data {
			data[k] = []byte(v)
		}
		maps.Copy(data, configMap.BinaryData)
	}

	var bundle []byte
	for _, value := range data {
		bundle = append(bundle, value...)
		bundle = append(bundle, '\n')
	}
	return bundle, nil
}

// readRegistryAuth reads registry credentials from a secret. It supports the
// same shapes as the task scripts: REGISTRY_AUTH_FILE_CONTENT, then
// .dockerconfigjson, then REGISTRY_USERNAME/REGISTRY_PASSWORD or
// REGISTRY_TOKEN. Docker config entries are selected by the registry they name.
func (r *Reconciler) readRegistryAuth(ctx context.Context, namespace, secretName, imageRef string) (*containertypes.DockerAuthConfig, error) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: secretName, Namespace: namespace}, secret); err != nil {
		return nil, err
	}

	// Auth-file content takes precedence over plain credentials, matching
	// read_registry_creds/setup_registry_auth in the task scripts.
	dockerConfig := secret.Data[registryAuthFileKey]
	if len(dockerConfig) == 0 {
		dockerConfig = secret.Data[corev1.DockerConfigJsonKey]
	}
	if len(dockerConfig) > 0 {
		auth, err := authFromDockerConfig(dockerConfig, imageRef)
		if err != nil {
			return nil, err
		}
		if auth != nil {
			return auth, nil
		}
	}

	auth := authFromSecretData(secret.Data)
	if auth == nil {
		return nil, nil
	}
	// A secret's registry is what scopes its credentials. Without a binding
	// there is no way to know the credentials belong to InputRef's registry,
	// so refuse rather than present them to an arbitrary host.
	secretRegistry := strings.TrimSpace(string(secret.Data[registryURLKey]))
	if secretRegistry == "" {
		return nil, fmt.Errorf("registry secret %q has no %s, cannot scope its credentials to %q", secretName, registryURLKey, imageRef)
	}
	if _, ok := registryAuthMatch(secretRegistry, imageRef); !ok {
		return nil, fmt.Errorf("registry secret %q is configured for %q, refusing to use it for %q", secretName, secretRegistry, imageRef)
	}
	return auth, nil
}

// authFromSecretData extracts the plain credential shapes the task scripts
// support: REGISTRY_USERNAME/REGISTRY_PASSWORD and REGISTRY_TOKEN.
func authFromSecretData(data map[string][]byte) *containertypes.DockerAuthConfig {
	if username, password := data[registryUsernameKey], data[registryPasswordKey]; len(username) > 0 && len(password) > 0 {
		return &containertypes.DockerAuthConfig{Username: string(username), Password: string(password)}
	}
	if token := data[registryTokenKey]; len(token) > 0 {
		// Match the task scripts, which use REGISTRY_TOKEN as a password with
		// the literal username "token".
		return &containertypes.DockerAuthConfig{Username: "token", Password: string(token)}
	}
	return nil
}

// dockerConfigEntry is one auths entry in a Docker config file.
type dockerConfigEntry struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	Auth          string `json:"auth"`
	IdentityToken string `json:"identitytoken"`
}

// authFromDockerConfig parses a Docker config file and returns the credentials
// for the registry hosting imageRef. Entries for other registries are ignored so
// credentials are never sent to a host they were not configured for, and the
// most specific entry with usable credentials wins.
func authFromDockerConfig(data []byte, imageRef string) (*containertypes.DockerAuthConfig, error) {
	var config struct {
		Auths map[string]dockerConfigEntry `json:"auths"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse docker config: %w", err)
	}

	// Visit keys in a stable order so equal-specificity entries resolve to the
	// same account on every reconcile, and skip entries without credentials.
	bestSpecificity := -1
	var best *containertypes.DockerAuthConfig
	var entryErr error
	for _, key := range slices.Sorted(maps.Keys(config.Auths)) {
		specificity, ok := registryAuthMatch(key, imageRef)
		if !ok || specificity < bestSpecificity {
			continue
		}
		auth, err := authFromDockerConfigEntry(config.Auths[key])
		if err != nil {
			if entryErr == nil {
				entryErr = err
			}
			continue
		}
		if auth == nil {
			continue
		}
		if specificity > bestSpecificity || best == nil {
			bestSpecificity, best = specificity, auth
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, entryErr
}

// registryAuthMatch reports whether authKey applies to imageRef and how specific
// the match is. A host-only key matches any repository on that host; a key with
// a repository path matches that path and its subpaths, and a longer path wins.
func registryAuthMatch(authKey, imageRef string) (int, bool) {
	keyHost, keyRepo := splitRegistryKey(authKey)
	refHost, refRepo := splitImageRef(imageRef)
	if keyHost == "" || keyHost != refHost {
		return 0, false
	}
	if keyRepo == "" {
		return 0, true
	}
	if refRepo == keyRepo || strings.HasPrefix(refRepo, keyRepo+"/") {
		return len(keyRepo), true
	}
	return 0, false
}

// splitRegistryKey returns the canonical host and optional repository path of an
// auth-file key or registry URL. A key written as a URL names the registry
// endpoint (often with a /v1/ suffix), not a repository, so only its host is
// kept.
func splitRegistryKey(raw string) (host, repo string) {
	if strings.Contains(raw, "://") {
		host, _, _ = strings.Cut(stripRegistryScheme(raw), "/")
		return canonicalRegistryHost(host), ""
	}

	host, repo, _ = strings.Cut(stripRegistryScheme(raw), "/")
	return canonicalRegistryHost(host), trimImageTag(repo)
}

// canonicalRegistryHost normalizes a registry host, folding Docker Hub aliases
// into the canonical name.
func canonicalRegistryHost(raw string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		return dockerHubRegistry
	}
	return host
}

// splitImageRef returns the canonical host and repository path of an image
// reference. A first component without a dot or port is a Docker Hub namespace.
func splitImageRef(raw string) (host, repo string) {
	value := stripRegistryScheme(raw)
	first, rest, hasSlash := strings.Cut(value, "/")
	if !hasSlash || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		return dockerHubRegistry, trimImageTag(value)
	}
	return canonicalRegistryHost(first), trimImageTag(rest)
}

func stripRegistryScheme(raw string) string {
	value := strings.TrimSpace(raw)
	if i := strings.Index(value, "://"); i >= 0 {
		value = value[i+len("://"):]
	}
	return strings.TrimPrefix(value, "//")
}

func trimImageTag(repo string) string {
	if at := strings.IndexByte(repo, '@'); at >= 0 {
		repo = repo[:at]
	}
	if colon := strings.LastIndexByte(repo, ':'); colon > strings.LastIndexByte(repo, '/') {
		repo = repo[:colon]
	}
	return strings.Trim(repo, "/")
}

func authFromDockerConfigEntry(entry dockerConfigEntry) (*containertypes.DockerAuthConfig, error) {
	if entry.Username != "" && entry.Password != "" {
		return &containertypes.DockerAuthConfig{Username: entry.Username, Password: entry.Password}, nil
	}
	if entry.IdentityToken != "" {
		return &containertypes.DockerAuthConfig{IdentityToken: entry.IdentityToken}, nil
	}
	if entry.Auth == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
	if err != nil {
		return nil, fmt.Errorf("decode docker config auth: %w", err)
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return nil, fmt.Errorf("docker config auth is not username:password")
	}
	return &containertypes.DockerAuthConfig{Username: username, Password: password}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	builder := ctrl.NewControllerManagedBy(mgr).For(&automotivev1alpha1.ImageReseal{})
	// Watching the runs requires their CRDs to exist: the cache syncs every
	// watched type before the controller starts, so a watch on an absent CRD
	// keeps the operator from starting at all — and then it could never report
	// that it is waiting for Tekton. Without the CRDs, the run's progress is
	// picked up by the controller's own requeues instead.
	installed, err := controllerutils.TektonInstalled(mgr.GetRESTMapper(), "TaskRun", "PipelineRun")
	if err != nil {
		return err
	}
	if installed {
		builder = builder.Owns(&tektonv1.TaskRun{}).Owns(&tektonv1.PipelineRun{})
	} else {
		mgr.GetLogger().Info("Tekton is not installed; the ImageReseal controller polls its runs instead of watching them")
		if err := controllerutils.WatchForTekton(mgr); err != nil {
			return err
		}
	}
	if err := builder.Complete(r); err != nil {
		return err
	}
	// Also run as a manager Runnable to sweep orphaned transient Secrets.
	return mgr.Add(r)
}
