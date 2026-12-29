package imagebuild

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	tekton "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	pipelineTaskPushDisk = "push-disk-artifact"
	pipelineTaskFlash    = "flash-image"
)

var errTerminalResultsPending = stderrors.New("terminal execution results are not settled")

func addArtifact(status *api.ImageBuildStatus, kind, url, digest string) {
	if url == "" {
		return
	}
	for i, existing := range status.Artifacts {
		if existing.Kind == kind && existing.URL == url {
			if digest != "" {
				status.Artifacts[i].Digest = digest
			}
			return
		}
	}
	status.Artifacts = append(status.Artifacts, api.ArtifactStatus{Kind: kind, URL: url, Digest: digest})
}

func observeTask(status *api.ImageBuildStatus, tr *tekton.TaskRun, stage string) {
	switch stage {
	case tasks.PipelineTaskBuildImage:
		addArtifact(status, "container", terminal.TaskResult(tr, "IMAGE_URL"), terminal.TaskResult(tr, "IMAGE_DIGEST"))
		if value := terminal.TaskResult(tr, "automotive-image-builder"); value != "" {
			status.AIBImageUsed = value
		}
		if value := terminal.TaskResult(tr, "builder-image"); value != "" {
			status.BuilderImageUsed = value
		}
		if timing, ok := parseBuildTiming(terminal.TaskResult(tr, "build-timing")); ok {
			status.Cost = timing.cost()
			observeSeed(status, timing.Seed)
		}
	case pipelineTaskPushDisk:
		addArtifact(status, "disk", terminal.TaskResult(tr, "IMAGE_URL"), terminal.TaskResult(tr, "IMAGE_DIGEST"))
	case "push-disk-artifact-s3":
		addArtifact(status, "s3", terminal.TaskResult(tr, "S3_URL"), "")
	case pipelineTaskFlash:
		phase, message := terminal.TaskPhase(tr)
		status.Flash = &api.FlashOutcomeStatus{Enabled: true, State: terminal.FlashState(phase), Message: message, LeaseID: terminal.TaskResult(tr, "lease-id")}
		// The flash task reuses the workspace's lease only when it fits the
		// target; a flash that holds another lease replaced it.
		if workspaceLease := paramValue(tr.Spec.Params, tasks.FlashWorkspaceLeaseParam); workspaceLease != "" && status.Flash.LeaseID != "" && workspaceLease != status.Flash.LeaseID {
			status.Flash.ReplacedWorkspaceLease = workspaceLease
		}
		status.LeaseID = status.Flash.LeaseID
	}
}

func paramValue(params tekton.Params, name string) string {
	for _, param := range params {
		if param.Name == name {
			return param.Value.StringVal
		}
	}
	return ""
}

// collectResults records what pr, the build's finished run, produced. pr is nil
// for a build that ends without one. Tekton writes a run's results along with
// its completion, so the copy the caller holds is final even if the run has been
// deleted since. The run's TaskRuns are read live, as the cache may not show
// them finished yet.
//
// Child results remain usable when aggregate pipeline results are absent because
// a referenced task failed or was skipped. Only emitted URLs prove publication.
func (r *ImageBuildReconciler) collectResults(ctx context.Context, ib *api.ImageBuild, pr *tekton.PipelineRun) error {
	if ib.Status.OCIRepoImagesUsed == nil {
		ib.Status.OCIRepoImagesUsed = append([]string(nil), ib.Spec.GetOCIRepoImages()...)
	}
	if ib.Spec.IsFlashEnabled() && ib.Status.Flash == nil {
		ib.Status.Flash = &api.FlashOutcomeStatus{Enabled: true, State: "NotStarted"}
	}
	if pr != nil {
		results := map[string]string{}
		for _, result := range pr.Status.Results {
			results[result.Name] = result.Value.StringVal
		}
		addArtifact(&ib.Status, "container", results["container-image-url"], results["container-image-digest"])
		addArtifact(&ib.Status, "disk", results["disk-artifact-url"], results["disk-artifact-digest"])
		addArtifact(&ib.Status, "s3", results["s3-artifact-url"], "")
		ib.Status.AIBImageUsed = ib.Spec.GetAIBImage()
		ib.Status.BuilderImageUsed = results["builder-image"]
		ib.Status.LeaseID = results["lease-id"]
		for _, child := range pr.Status.ChildReferences {
			if child.Kind != "" && child.Kind != "TaskRun" {
				continue
			}
			if err := collectPipelineChild(ctx, r.APIReader, ib, child); err != nil {
				return err
			}
		}
		setCompletion(&ib.Status, pr.Status.CompletionTime)
	}
	terminal.NormalizeResults(&ib.Status)
	return nil
}

func collectPipelineChild(
	ctx context.Context,
	reader client.Reader,
	ib *api.ImageBuild,
	child tekton.ChildStatusReference,
) error {
	tr, err := readResultTask(ctx, reader, ib.Namespace, child.Name)
	if err != nil {
		return err
	}
	if tr == nil {
		if child.PipelineTaskName == pipelineTaskFlash && ib.Status.Flash != nil && ib.Status.Flash.State == "NotStarted" {
			ib.Status.Flash = nil
		}
		return nil
	}
	observeTask(&ib.Status, tr, child.PipelineTaskName)
	if child.PipelineTaskName == tasks.PipelineTaskBuildImage && tr.Status.PodName != "" {
		pod := &corev1.Pod{}
		if err := reader.Get(ctx, types.NamespacedName{Namespace: ib.Namespace, Name: tr.Status.PodName}, pod); err != nil {
			if !errors.IsNotFound(err) {
				ctrl.LoggerFrom(ctx).Error(err, "Unable to read build pod for OCI repository provenance", "namespace", ib.Namespace, "pod", tr.Status.PodName)
			}
			return nil
		}
		statuses := append(append([]corev1.ContainerStatus(nil), pod.Status.InitContainerStatuses...), pod.Status.ContainerStatuses...)
		for _, status := range statuses {
			for _, mount := range status.VolumeMounts {
				if mount.Name == tasks.OCIRepoVolumeName && mount.VolumeStatus != nil && mount.VolumeStatus.Image != nil && mount.VolumeStatus.Image.ImageRef != "" {
					imageRef := mount.VolumeStatus.Image.ImageRef
					if refs := ib.Spec.GetOCIRepoImages(); strings.HasPrefix(imageRef, "sha256:") && !strings.ContainsAny(imageRef, "/@") && len(refs) > 0 {
						repository, _, _ := strings.Cut(refs[0], "@")
						if colon := strings.LastIndex(repository, ":"); colon > strings.LastIndex(repository, "/") {
							repository = repository[:colon]
						}
						imageRef = repository + "@" + imageRef
					}
					ib.Status.OCIRepoImagesUsed = []string{imageRef}
					return nil
				}
			}
		}
	}
	return nil
}

// buildImageTask reads the TaskRun of the build task of run, which has
// finished, or nil when there is none.
func (r *ImageBuildReconciler) buildImageTask(ctx context.Context, run *tekton.PipelineRun) (*tekton.TaskRun, error) {
	for _, child := range run.Status.ChildReferences {
		if child.PipelineTaskName == tasks.PipelineTaskBuildImage {
			return readResultTask(ctx, r.APIReader, run.Namespace, child.Name)
		}
	}
	return nil, nil
}

func readResultTask(
	ctx context.Context,
	reader client.Reader,
	namespace, name string,
) (*tekton.TaskRun, error) {
	tr := &tekton.TaskRun{}
	if err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, tr); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if !isTaskRunCompleted(tr) {
		return nil, fmt.Errorf("%w: TaskRun %s", errTerminalResultsPending, tr.Name)
	}
	return tr, nil
}

func setCompletion(status *api.ImageBuildStatus, completed *metav1.Time) {
	if completed != nil && !completed.IsZero() && (status.CompletionTime == nil || completed.After(status.CompletionTime.Time)) {
		status.CompletionTime = completed.DeepCopy()
	}
}

// cancellationRuns lists the PipelineRuns and TaskRuns started for a build. It
// reads them live: nothing stops a run of a build that is already Cancelled, so
// a run the cache does not hold yet must not be missed.
func (r *ImageBuildReconciler) cancellationRuns(ctx context.Context, ib *api.ImageBuild) ([]tekton.PipelineRun, []tekton.TaskRun, error) {
	started := []client.ListOption{client.InNamespace(ib.Namespace), client.MatchingLabels{api.LabelImageBuildName: ib.Name}}
	runs := &tekton.PipelineRunList{}
	if err := r.APIReader.List(ctx, runs, started...); err != nil {
		return nil, nil, err
	}
	tasks := &tekton.TaskRunList{}
	if err := r.APIReader.List(ctx, tasks, started...); err != nil {
		return nil, nil, err
	}
	return runs.Items, tasks.Items, nil
}

func (r *ImageBuildReconciler) handleCancellation(ctx context.Context, ib *api.ImageBuild) (ctrl.Result, error) {
	runs, tasks, err := r.cancellationRuns(ctx, ib)
	if err != nil {
		return ctrl.Result{}, err
	}
	plan := planCancellation(ib, runs, tasks)
	if plan.run != nil && ib.Status.PipelineRunName == "" {
		if err := r.updateStatus(ctx, ib, ib.Status.Phase, ib.Status.Message, func(fresh *api.ImageBuild) { recordPipelineRun(fresh, plan.run) }); err != nil {
			return ctrl.Result{}, err
		}
	}
	for _, pr := range plan.stopRuns {
		patch := client.MergeFrom(pr.DeepCopy())
		pr.Spec.Status = tekton.PipelineRunSpecStatusCancelled
		if err := r.Patch(ctx, pr, patch); err != nil {
			return ctrl.Result{}, err
		}
	}
	for _, tr := range plan.stopTasks {
		patch := client.MergeFrom(tr.DeepCopy())
		tr.Spec.Status = tekton.TaskRunSpecStatusCancelled
		if err := r.Patch(ctx, tr, patch); err != nil {
			return ctrl.Result{}, err
		}
	}
	if !isTerminalPhase(plan.phase) {
		return ctrl.Result{RequeueAfter: time.Second * 5}, nil
	}
	return ctrl.Result{}, r.finishBuild(ctx, ib, plan.run, plan.phase)
}

func latestPipelineRun(runs []tekton.PipelineRun) *tekton.PipelineRun {
	latest := &runs[0]
	for i := 1; i < len(runs); i++ {
		if runs[i].CreationTimestamp.After(latest.CreationTimestamp.Time) ||
			(runs[i].CreationTimestamp.Equal(&latest.CreationTimestamp) && runs[i].Name > latest.Name) {
			latest = &runs[i]
		}
	}
	return latest
}

func pipelineCancelled(pr *tekton.PipelineRun) bool {
	for _, cond := range pr.Status.Conditions {
		if cond.Type == conditionSucceeded && cond.Reason == string(tekton.PipelineRunReasonCancelled) {
			return true
		}
	}
	return false
}
