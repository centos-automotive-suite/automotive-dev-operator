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
	addArtifactStatus(status, api.ArtifactStatus{Kind: kind, URL: url, Digest: digest})
}

func addArtifactStatus(status *api.ImageBuildStatus, artifact api.ArtifactStatus) {
	if artifact.URL == "" {
		return
	}
	for i, existing := range status.Artifacts {
		if existing.Kind == artifact.Kind && existing.URL == artifact.URL {
			if artifact.Digest != "" {
				status.Artifacts[i].Digest = artifact.Digest
			}
			if artifact.Endpoint != "" {
				status.Artifacts[i].Endpoint = artifact.Endpoint
			}
			return
		}
	}
	status.Artifacts = append(status.Artifacts, artifact)
}

func hasArtifactKind(status *api.ImageBuildStatus, kind string) bool {
	for _, artifact := range status.Artifacts {
		if artifact.Kind == kind {
			return true
		}
	}
	return false
}

// addS3Artifacts records each object from the S3_OBJECTS listing, falling back
// to S3_URL for tasks that predate the listing or whose listing did not fit.
// Each line is "<name>\t<sha256 hex>", name relative to S3_URL up to its last "/".
func addS3Artifacts(status *api.ImageBuildStatus, tr *tekton.TaskRun, endpoint string) {
	s3URL := terminal.TaskResult(tr, "S3_URL")
	listing := terminal.TaskResult(tr, "S3_OBJECTS")
	if strings.TrimSpace(listing) == "" || !strings.Contains(s3URL, "/") {
		addArtifactStatus(status, api.ArtifactStatus{Kind: "s3", URL: s3URL, Endpoint: endpoint})
		return
	}
	base := s3URL[:strings.LastIndex(s3URL, "/")+1]
	for line := range strings.Lines(listing) {
		line = strings.TrimSuffix(line, "\n")
		tab := strings.LastIndexByte(line, '\t')
		if tab <= 0 {
			continue
		}
		addArtifactStatus(status, api.ArtifactStatus{
			Kind: "s3", URL: base + line[:tab], Digest: "sha256:" + line[tab+1:], Endpoint: endpoint,
		})
	}
}

// taskParam returns the value a TaskRun was started with, so status reports
// what the task used even if the ImageBuild spec changed afterwards.
func taskParam(tr *tekton.TaskRun, name string) (string, bool) {
	for _, param := range tr.Spec.Params {
		if param.Name == name {
			return param.Value.StringVal, true
		}
	}
	return "", false
}

func observeTask(status *api.ImageBuildStatus, tr *tekton.TaskRun, stage, s3Endpoint string) {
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
		}
	case pipelineTaskPushDisk:
		addArtifact(status, "disk", terminal.TaskResult(tr, "IMAGE_URL"), terminal.TaskResult(tr, "IMAGE_DIGEST"))
	case "push-disk-artifact-s3":
		if endpoint, ok := taskParam(tr, "s3-endpoint"); ok {
			s3Endpoint = endpoint
		}
		addS3Artifacts(status, tr, s3Endpoint)
	case pipelineTaskFlash:
		phase, message := terminal.TaskPhase(tr)
		status.Flash = &api.FlashOutcomeStatus{Enabled: true, State: terminal.FlashState(phase), Message: message, LeaseID: terminal.TaskResult(tr, "lease-id")}
		// The flash task reuses the workspace's lease only when it fits the
		// target; a flash that holds another lease replaced it.
		if workspaceLease := taskParam(tr, tasks.FlashWorkspaceLeaseParam); workspaceLease != "" && status.Flash.LeaseID != "" && workspaceLease != status.Flash.LeaseID {
			status.Flash.ReplacedWorkspaceLease = workspaceLease
		}
		status.LeaseID = status.Flash.LeaseID
	}
}

func taskParam(tr *tekton.TaskRun, name string) string {
	for _, param := range tr.Spec.Params {
		if param.Name == name {
			return param.Value.StringVal
		}
	}
	return ""
}

// Child results remain usable when aggregate pipeline results are absent because
// a referenced task failed or was skipped. Only emitted URLs prove publication.
func (r *ImageBuildReconciler) collectResults(ctx context.Context, ib *api.ImageBuild, requireSettled bool) error {
	reader := client.Reader(r.Client)
	if r.APIReader != nil {
		reader = r.APIReader
	}
	if ib.Status.OCIRepoImagesUsed == nil {
		ib.Status.OCIRepoImagesUsed = append([]string(nil), ib.Spec.GetOCIRepoImages()...)
	}
	if ib.Spec.IsFlashEnabled() && ib.Status.Flash == nil {
		ib.Status.Flash = &api.FlashOutcomeStatus{Enabled: true, State: "NotStarted"}
	}
	if ib.Status.PipelineRunName != "" {
		pr := &tekton.PipelineRun{}
		err := reader.Get(ctx, types.NamespacedName{Namespace: ib.Namespace, Name: ib.Status.PipelineRunName}, pr)
		if err != nil && !errors.IsNotFound(err) {
			return err
		}
		if err == nil {
			results := map[string]string{}
			for _, result := range pr.Status.Results {
				results[result.Name] = result.Value.StringVal
			}
			addArtifact(&ib.Status, "container", results["container-image-url"], results["container-image-digest"])
			addArtifact(&ib.Status, "disk", results["disk-artifact-url"], results["disk-artifact-digest"])
			if results["builder-image"] != "" {
				ib.Status.BuilderImageUsed = results["builder-image"]
			}
			for _, child := range pr.Status.ChildReferences {
				if child.Kind != "" && child.Kind != "TaskRun" {
					continue
				}
				if err := collectPipelineChild(ctx, reader, ib, child, requireSettled); err != nil {
					return err
				}
			}
			// For multi-part uploads s3-artifact-url is only the prefix; use it
			// only when no S3 task reported its objects (e.g. it was pruned).
			if !hasArtifactKind(&ib.Status, "s3") {
				addArtifactStatus(&ib.Status, api.ArtifactStatus{
					Kind: "s3", URL: results["s3-artifact-url"], Endpoint: ib.Spec.GetS3Endpoint(),
				})
			}
			if ib.Status.Phase == phaseBuilding || ib.Status.Phase == phaseCancelled {
				setCompletion(&ib.Status, pr.Status.CompletionTime)
			}
		}
	}
	terminal.NormalizeResults(&ib.Status)
	return nil
}

func collectPipelineChild(
	ctx context.Context,
	reader client.Reader,
	ib *api.ImageBuild,
	child tekton.ChildStatusReference,
	requireSettled bool,
) error {
	tr, err := readResultTask(ctx, reader, ib.Namespace, child.Name, requireSettled)
	if err != nil {
		return err
	}
	if tr == nil {
		if child.PipelineTaskName == pipelineTaskFlash && ib.Status.Flash != nil && ib.Status.Flash.State == "NotStarted" {
			ib.Status.Flash = nil
		}
		return nil
	}
	observeTask(&ib.Status, tr, child.PipelineTaskName, ib.Spec.GetS3Endpoint())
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

func readResultTask(
	ctx context.Context,
	reader client.Reader,
	namespace, name string,
	requireSettled bool,
) (*tekton.TaskRun, error) {
	tr := &tekton.TaskRun{}
	if err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, tr); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if requireSettled && !isTaskRunCompleted(tr) {
		return nil, fmt.Errorf("%w: TaskRun %s", errTerminalResultsPending, tr.Name)
	}
	return tr, nil
}

func setCompletion(status *api.ImageBuildStatus, completed *metav1.Time) {
	if completed != nil && !completed.IsZero() && (status.CompletionTime == nil || completed.After(status.CompletionTime.Time)) {
		status.CompletionTime = completed.DeepCopy()
	}
}

func (r *ImageBuildReconciler) cancellationRuns(ctx context.Context, ib *api.ImageBuild) (*tekton.PipelineRunList, *tekton.TaskRunList, error) {
	prs := &tekton.PipelineRunList{}
	trs := &tekton.TaskRunList{}
	options := []client.ListOption{client.InNamespace(ib.Namespace), client.MatchingLabels{api.LabelImageBuildName: ib.Name}}
	if err := r.List(ctx, prs, options...); err != nil {
		return nil, nil, err
	}
	if err := r.List(ctx, trs, options...); err != nil {
		return nil, nil, err
	}
	if ib.Status.PipelineRunName != "" {
		pr := &tekton.PipelineRun{}
		err := r.Get(ctx, types.NamespacedName{Namespace: ib.Namespace, Name: ib.Status.PipelineRunName}, pr)
		if err != nil && !errors.IsNotFound(err) {
			return nil, nil, err
		}
		if err == nil {
			prs.Items = append(prs.Items, *pr)
		}
	}
	if name := ib.Status.SourceTaskRunName; name != "" {
		tr := &tekton.TaskRun{}
		err := r.Get(ctx, types.NamespacedName{Namespace: ib.Namespace, Name: name}, tr)
		if err != nil && !errors.IsNotFound(err) {
			return nil, nil, err
		}
		if err == nil {
			trs.Items = append(trs.Items, *tr)
		}
	}
	for _, pr := range prs.Items {
		for _, child := range pr.Status.ChildReferences {
			if child.Kind != "" && child.Kind != "TaskRun" {
				continue
			}
			tr := &tekton.TaskRun{}
			err := r.Get(ctx, types.NamespacedName{Namespace: ib.Namespace, Name: child.Name}, tr)
			if err != nil && !errors.IsNotFound(err) {
				return nil, nil, err
			}
			if err == nil {
				trs.Items = append(trs.Items, *tr)
			}
		}
	}
	return prs, trs, nil
}

func (r *ImageBuildReconciler) handleCancellation(ctx context.Context, ib *api.ImageBuild) (ctrl.Result, error) {
	prs, trs, err := r.cancellationRuns(ctx, ib)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ib.Status.PipelineRunName == "" && len(prs.Items) > 0 {
		latest := latestPipelineRun(prs.Items)
		if err := r.updateStatus(ctx, ib, ib.Status.Phase, ib.Status.Message, func(fresh *api.ImageBuild) { fresh.Status.PipelineRunName = latest.Name }); err != nil {
			return ctrl.Result{}, err
		}
	}
	active := false
	seen := map[string]bool{}
	for i := range prs.Items {
		pr := &prs.Items[i]
		if seen[pr.Name] {
			continue
		}
		seen[pr.Name] = true
		if pr.Status.CompletionTime != nil && !pr.Status.CompletionTime.IsZero() {
			continue
		}
		active = true
		if !pr.IsCancelled() {
			patch := client.MergeFrom(pr.DeepCopy())
			pr.Spec.Status = tekton.PipelineRunSpecStatusCancelled
			if err := r.Patch(ctx, pr, patch); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	seen = map[string]bool{}
	for i := range trs.Items {
		tr := &trs.Items[i]
		if seen[tr.Name] {
			continue
		}
		seen[tr.Name] = true
		if tr.Status.CompletionTime != nil && !tr.Status.CompletionTime.IsZero() {
			continue
		}
		active = true
		if !tr.IsCancelled() {
			patch := client.MergeFrom(tr.DeepCopy())
			tr.Spec.Status = tekton.TaskRunSpecStatusCancelled
			if err := r.Patch(ctx, tr, patch); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	if active {
		return ctrl.Result{RequeueAfter: time.Second * 5}, nil
	}
	if ib.Status.Phase == phaseBuilding && ib.Status.PipelineRunName != "" {
		for i := range prs.Items {
			if prs.Items[i].Name == ib.Status.PipelineRunName && prs.Items[i].IsSuccessful() {
				return r.checkBuildProgress(ctx, ib)
			}
		}
	}
	return ctrl.Result{}, r.updateStatus(ctx, ib, phaseCancelled, "Build cancelled by user")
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
