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
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/containers/image/v5/docker"
	containertypes "github.com/containers/image/v5/types"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	pod "github.com/tektoncd/pipeline/pkg/apis/pipeline/pod"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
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

// Reconciler reconciles an ImageReseal object
type Reconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Log      logr.Logger
	Recorder events.EventRecorder
}

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagereseals/finalizers,verbs=update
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

	switch sealed.Status.Phase {
	case "", phasePending:
		return r.handlePending(ctx, sealed)
	case phaseRunning:
		return r.handleRunning(ctx, sealed)
	case phaseCompleted, phaseFailed:
		// Retry cleanup of any transient secrets that failed to delete.
		if err := r.cleanupTransientSecrets(ctx, sealed, log.FromContext(ctx)); err != nil {
			return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
		}
		return ctrl.Result{}, nil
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

	// The API creates the job before its transient Secrets, so a just-admitted
	// job can be reconciled before they land; starting the run without them
	// would only fail at mounting the workspaces. Wait a little for them, but
	// not forever: a Secret that never arrives (the API died, or a user's ref
	// was deleted) must fail the job with a reason instead of leaving it Pending,
	// where it would also block cleanup in the namespace.
	missing, err := r.missingSetupSecret(ctx, sealed)
	if err != nil {
		return ctrl.Result{}, err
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
			fmt.Sprintf("setup secret %s does not exist", missing))
	}

	// Auto-detect architecture from source container image if not specified
	if sealed.Spec.Architecture == "" && sealed.Spec.InputRef != "" {
		arch, err := r.detectImageArch(ctx, sealed.Spec.InputRef, sealed.Namespace, sealed.Spec.SecretRef)
		if err != nil {
			logger.Info("Could not auto-detect architecture from source image, will rely on node detection", "error", err)
		} else if arch != "" {
			logger.Info("Auto-detected architecture from source image", "arch", arch)
			sealed.Spec.Architecture = arch
		}
	}

	buildConfig, err := r.resolveBuildConfig(ctx)
	if err != nil {
		return r.updateStatus(ctx, sealed, phaseFailed, fmt.Sprintf("Failed to resolve build config: %v", err))
	}
	if err := r.ensureSealedTasks(ctx, sealed.Namespace, buildConfig); err != nil {
		return r.updateStatus(ctx, sealed, phaseFailed, fmt.Sprintf("Failed to ensure reseal tasks: %v", err))
	}

	if len(stages) == 1 {
		tr, err := r.createSealedTaskRun(ctx, sealed, stages[0])
		if err != nil {
			return r.updateStatus(ctx, sealed, phaseFailed, fmt.Sprintf("Failed to create TaskRun: %v", err))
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
		pr, err := r.createSealedPipelineRun(ctx, sealed, stages)
		if err != nil {
			return r.updateStatus(ctx, sealed, phaseFailed, fmt.Sprintf("Failed to create PipelineRun: %v", err))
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

func (r *Reconciler) createSealedTaskRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, operation string) (*tektonv1.TaskRun, error) {
	taskRunName := sealed.Name
	existingTR := &tektonv1.TaskRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: taskRunName, Namespace: sealed.Namespace}, existingTR); err == nil {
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

	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, client.ObjectKey{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil {
		return nil, fmt.Errorf("failed to fetch OperatorConfig: %w", err)
	}

	params := []tektonv1.Param{
		{Name: "input-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.InputRef}},
		{Name: "output-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.OutputRef}},
		{Name: "signed-ref", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: signedRef}},
		{Name: "aib-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.GetAIBImage()}},
		{Name: "builder-image", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.BuilderImage}},
		{Name: "architecture", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: sealed.Spec.Architecture}},
		{Name: "insecure-registry", Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: fmt.Sprintf("%t", operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.InsecureRegistry)}},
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
		Spec: trSpec,
	}
	if err := r.Create(ctx, tr); err != nil {
		return nil, fmt.Errorf("create TaskRun: %w", err)
	}
	return tr, nil
}

func (r *Reconciler) createSealedPipelineRun(ctx context.Context, sealed *automotivev1alpha1.ImageReseal, stages []string) (*tektonv1.PipelineRun, error) {
	prName := sealed.Name
	existing := &tektonv1.PipelineRun{}
	if err := r.Get(ctx, client.ObjectKey{Name: prName, Namespace: sealed.Namespace}, existing); err == nil {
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

	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, client.ObjectKey{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil {
		return nil, fmt.Errorf("failed to fetch OperatorConfig: %w", err)
	}
	insecureRegistry := fmt.Sprintf("%t", operatorConfig.Spec.OSBuilds != nil && operatorConfig.Spec.OSBuilds.InsecureRegistry)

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
		Name:      prName,
		Namespace: sealed.Namespace,
		Labels: map[string]string{
			"app.kubernetes.io/managed-by":                "automotive-dev-operator",
			"automotive.sdv.cloud.redhat.com/imagereseal": sealed.Name,
		},
		OwnerReferences: []metav1.OwnerReference{
			{APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal", Name: sealed.Name, UID: sealed.UID, Controller: new(true)},
		},
		Spec: prSpec,
	}
	if err := r.Create(ctx, pr); err != nil {
		return nil, fmt.Errorf("create PipelineRun: %w", err)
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

// setupSecretWait is how long a job waits for its setup Secrets before failing.
// The API creates the transient ones right after the job, so this only elapses
// when they will never arrive.
const setupSecretWait = 2 * time.Minute

// missingSetupSecret returns the name of the first setup Secret that does not
// exist, or "" when all are present. The API creates a job before its transient
// Secrets, so a just-admitted job can be reconciled in that window;
// user-provided Secrets may have been deleted since.
func (r *Reconciler) missingSetupSecret(ctx context.Context, sealed *automotivev1alpha1.ImageReseal) (string, error) {
	for _, name := range []string{sealed.Spec.SecretRef, sealed.Spec.KeySecretRef, sealed.Spec.KeyPasswordSecretRef} {
		if name == "" {
			continue
		}
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Name: name, Namespace: sealed.Namespace}, secret); err != nil {
			if k8serrors.IsNotFound(err) {
				return name, nil
			}
			return "", err
		}
	}
	return "", nil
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
		if err := r.deleteSecret(ctx, secret, ref.secretType, log); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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

func (r *Reconciler) resolveBuildConfig(ctx context.Context) (*tasks.BuildConfig, error) {
	operatorConfig := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, client.ObjectKey{Name: "config", Namespace: controllerutils.OperatorNamespace()}, operatorConfig); err != nil {
		if k8serrors.IsNotFound(err) {
			return &tasks.BuildConfig{}, nil
		}
		return nil, err
	}
	bc := &tasks.BuildConfig{
		AutomotiveImageBuilderImage: operatorConfig.Spec.GetImages().GetAutomotiveImageBuilderImage(),
	}
	if operatorConfig.Spec.OSBuilds != nil {
		controllerutils.ApplyTrustedCABundleFromOSBuilds(bc, operatorConfig.Spec.OSBuilds)
	}
	return bc, nil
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
// Uses registry credentials from SecretRef when available.
func (r *Reconciler) detectImageArch(ctx context.Context, imageRef, namespace, secretRef string) (string, error) {
	sysCtx := &containertypes.SystemContext{
		DockerInsecureSkipTLSVerify: containertypes.OptionalBoolTrue,
	}

	if secretRef != "" {
		auth, err := r.readRegistryAuth(ctx, namespace, secretRef)
		if err == nil && auth != nil {
			sysCtx.DockerAuthConfig = auth
		}
	}

	ref, err := docker.ParseReference("//" + imageRef)
	if err != nil {
		return "", fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}

	img, err := ref.NewImage(ctx, sysCtx)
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

// readRegistryAuth reads registry credentials (REGISTRY_USERNAME / REGISTRY_PASSWORD) from a secret.
func (r *Reconciler) readRegistryAuth(ctx context.Context, namespace, secretName string) (*containertypes.DockerAuthConfig, error) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: secretName, Namespace: namespace}, secret); err != nil {
		return nil, err
	}
	username := string(secret.Data["REGISTRY_USERNAME"])
	password := string(secret.Data["REGISTRY_PASSWORD"])
	if username != "" && password != "" {
		return &containertypes.DockerAuthConfig{Username: username, Password: password}, nil
	}
	return nil, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).
		For(&automotivev1alpha1.ImageReseal{}).
		Owns(&tektonv1.TaskRun{}).
		Owns(&tektonv1.PipelineRun{}).
		Complete(r); err != nil {
		return err
	}
	// Also run as a manager Runnable to sweep orphaned transient Secrets.
	return mgr.Add(r)
}
