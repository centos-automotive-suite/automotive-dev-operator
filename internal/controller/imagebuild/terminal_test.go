package imagebuild

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	tekton "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	knative "knative.dev/pkg/apis/duck/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func resultTask(name, reason string, values map[string]string) *tekton.TaskRun {
	now := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	tr := &tekton.TaskRun{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "test-ns", Labels: map[string]string{api.LabelImageBuildName: "result-build"}}}
	tr.Status.StartTime = &now
	if reason != "Running" {
		tr.Status.CompletionTime = &now
	}
	state := corev1.ConditionFalse
	if reason == "Succeeded" {
		state = corev1.ConditionTrue
	}
	if reason == "Running" {
		state = corev1.ConditionUnknown
	}
	tr.Status.Conditions = knative.Conditions{{Type: "Succeeded", Status: state, Reason: reason, Message: reason}}
	for key, value := range values {
		tr.Status.Results = append(tr.Status.Results, tekton.TaskRunResult{Name: key, Value: tekton.ParamValue{Type: tekton.ParamTypeString, StringVal: value}})
	}
	return tr
}

func terminalBuild() *api.ImageBuild {
	return &api.ImageBuild{ObjectMeta: metav1.ObjectMeta{Name: "result-build", Namespace: "test-ns"},
		Spec:   api.ImageBuildSpec{Flash: &api.FlashSpec{ClientConfigSecretRef: "device"}},
		Status: api.ImageBuildStatus{Phase: phaseBuilding, PipelineRunName: "pipeline"}}
}

func resultPipeline(ib *api.ImageBuild, reason string, children ...*tekton.TaskRun) *tekton.PipelineRun {
	now := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	pr := &tekton.PipelineRun{ObjectMeta: metav1.ObjectMeta{Name: ib.Status.PipelineRunName, Namespace: ib.Namespace, Labels: map[string]string{api.LabelImageBuildName: ib.Name}}}
	pr.Status.CompletionTime = &now
	state := corev1.ConditionFalse
	if reason == "Succeeded" {
		state = corev1.ConditionTrue
	}
	pr.Status.Conditions = knative.Conditions{{Type: "Succeeded", Status: state, Reason: reason}}
	for _, tr := range children {
		pr.Status.ChildReferences = append(pr.Status.ChildReferences, tekton.ChildStatusReference{Name: tr.Name, PipelineTaskName: tr.Name})
	}
	return pr
}

func TestPipelineTerminalArtifacts(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name, failed string
		count        int
		flash        string
	}{
		{"success", "", 3, "Succeeded"},
		{"build failure", "build-image", 0, "NotStarted"},
		{"disk publication failure", "push-disk-artifact", 1, "NotStarted"},
		{"s3 publication failure", "push-disk-artifact-s3", 2, "NotStarted"},
		{"flash failure after publication", "flash-image", 3, "Failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			stages := []string{"build-image", "push-disk-artifact", "push-disk-artifact-s3", "flash-image"}
			values := []map[string]string{{"IMAGE_URL": "registry/container", "IMAGE_DIGEST": digest, "build-timing": `{"artifact_bytes":700,"downloaded_bytes":800,"peak_workspace_bytes":900}`}, {"IMAGE_URL": "registry/disk"}, {"S3_URL": "s3://bucket/image"}, {"lease-id": "lease-42"}}
			children := []*tekton.TaskRun{}
			for i, stage := range stages {
				reason := "Succeeded"
				v := values[i]
				if stage == tc.failed {
					reason = "Failed"
					if stage != "flash-image" {
						v = nil
					}
				}
				children = append(children, resultTask(stage, reason, v))
				if stage == tc.failed {
					break
				}
			}
			reason := "Succeeded"
			if tc.failed != "" {
				reason = "Failed"
			}
			pr := resultPipeline(ib, reason, children...)
			objects := []client.Object{ib, pr}
			for _, tr := range children {
				objects = append(objects, tr)
			}
			r := newTestReconciler(objects...)
			if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
				t.Fatal(err)
			}
			result := ib.Status.TerminalResult
			if result == nil || len(result.Artifacts) != tc.count || result.Flash.State != tc.flash {
				t.Fatalf("unexpected result: %+v", result)
			}
			want := phaseCompleted
			if tc.failed != "" {
				want = phaseFailed
			}
			if ib.Status.Phase != want || result.Phase != want || !result.CompletedAt.Equal(pr.Status.CompletionTime) {
				t.Fatalf("terminal status: %+v", ib.Status)
			}
			wantCost := &api.BuildCost{ArtifactBytes: new(int64(700)), DownloadedBytes: new(int64(800)), PeakWorkspaceBytes: new(int64(900))}
			if tc.failed == "build-image" {
				wantCost = nil
			}
			if !reflect.DeepEqual(ib.Status.Cost, wantCost) {
				t.Fatalf("cost = %+v, want %+v", ib.Status.Cost, wantCost)
			}
			if tc.count > 0 && result.Artifacts[0].Digest != digest {
				t.Fatal("lost available digest")
			}
			if tc.count > 1 && result.Artifacts[1].Digest != "" {
				t.Fatal("fabricated disk digest")
			}
			if tc.flash != "NotStarted" && result.Flash.LeaseID != "lease-42" {
				t.Fatal("lost flash lease")
			}
		})
	}
}

func TestTerminalCollectionUsesAuthoritativeChildState(t *testing.T) {
	ib := terminalBuild()
	running := resultTask("flash-image", "Running", nil)
	completed := resultTask("flash-image", "Succeeded", map[string]string{"lease-id": "lease-final"})
	pr := resultPipeline(ib, "Succeeded", running)
	r := newTestReconciler(ib, pr, running)
	r.APIReader = newTestReconciler(ib.DeepCopy(), pr.DeepCopy(), completed).Client

	if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
		t.Fatal(err)
	}
	if ib.Status.TerminalResult == nil || ib.Status.TerminalResult.Flash.State != "Succeeded" ||
		ib.Status.TerminalResult.Flash.LeaseID != "lease-final" {
		t.Fatalf("terminal result did not use authoritative child: %+v", ib.Status.TerminalResult)
	}
}

// A completed flash build moves its workspace to the flash's lease, so the
// build reports the workspace's lease when the flash held another one.
func TestFlashReportsReplacedWorkspaceLease(t *testing.T) {
	for _, tc := range []struct {
		name, flash, workspaceLease, leaseID, want string
	}{
		{"workspace lease reused", "Succeeded", "lease-ws", "lease-ws", ""},
		{"workspace lease replaced", "Succeeded", "lease-ws", "lease-new", "lease-ws"},
		{"no workspace lease", "Succeeded", "", "lease-new", ""},
		{"failed flash released its lease", "Failed", "lease-ws", "", ""},
		{"replaced workspace lease is cut to the schema bound", "Succeeded", strings.Repeat("w", 300), "lease-new", strings.Repeat("w", 253)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			flash := resultTask(pipelineTaskFlash, tc.flash, map[string]string{"lease-id": tc.leaseID})
			flash.Spec.Params = tekton.Params{{Name: tasks.FlashWorkspaceLeaseParam, Value: *tekton.NewStructuredValues(tc.workspaceLease)}}
			r := newTestReconciler(ib, resultPipeline(ib, tc.flash, flash), flash)

			if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
				t.Fatal(err)
			}
			if ib.Status.TerminalResult == nil || ib.Status.TerminalResult.Flash == nil {
				t.Fatalf("no terminal flash result: %+v", ib.Status.TerminalResult)
			}
			if got := ib.Status.TerminalResult.Flash.ReplacedWorkspaceLease; got != tc.want {
				t.Errorf("replaced workspace lease = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTerminalCollectionWaitsForAuthoritativeChild(t *testing.T) {
	ib := terminalBuild()
	running := resultTask("flash-image", "Running", nil)
	pr := resultPipeline(ib, "Succeeded", running)
	r := newTestReconciler(ib, pr, running)
	r.APIReader = newTestReconciler(ib.DeepCopy(), pr.DeepCopy(), running.DeepCopy()).Client

	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ib)})
	if err != nil {
		t.Fatal(err)
	}
	stored := &api.ImageBuild{}
	if err := r.Get(context.Background(), client.ObjectKeyFromObject(ib), stored); err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != 5*time.Second || stored.Status.TerminalResult != nil {
		t.Fatalf("result=%+v terminal=%+v", result, stored.Status.TerminalResult)
	}
}

func TestActivePipelineDoesNotPatchStatus(t *testing.T) {
	ib := terminalBuild()
	pr := resultPipeline(ib, "Running")
	pr.Status.CompletionTime = nil
	r := newTestReconciler(ib, pr)
	patched := false
	r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResource string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if subResource == "status" {
				patched = true
			}
			return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
		},
	})

	result, err := r.checkBuildProgress(context.Background(), ib)
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != 30*time.Second || patched {
		t.Fatalf("result=%+v patched=%t", result, patched)
	}
}

func TestTerminalMissingChildrenAndResults(t *testing.T) {
	ib := terminalBuild()
	pr := resultPipeline(ib, "Failed", resultTask("build-image", "Succeeded", nil), resultTask("flash-image", "Failed", nil))
	pr.Status.Results = []tekton.PipelineRunResult{{Name: "container-image-url", Value: *tekton.NewStructuredValues("registry/container")}}
	r := newTestReconciler(ib, pr)
	if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
		t.Fatal(err)
	}
	result := ib.Status.TerminalResult
	if result == nil || len(result.Artifacts) != 1 || result.Artifacts[0].Digest != "" || result.Flash != nil {
		t.Fatalf("missing children: %+v", result)
	}
}

func TestCancellationWaitsForExecution(t *testing.T) {
	for _, stage := range []string{"Pending", "Building"} {
		t.Run(stage, func(t *testing.T) {
			ib := terminalBuild()
			ib.Status.Phase = stage
			ib.Status.PipelineRunName = ""
			ib.Annotations = map[string]string{terminal.CancellationAnnotation: "true"}
			objects := []client.Object{ib}
			var tr *tekton.TaskRun
			if stage != "Pending" {
				tr = resultTask("active", "Running", nil)
				tr.Labels = map[string]string{api.LabelImageBuildName: ib.Name}
				objects = append(objects, tr)
			}
			r := newTestReconciler(objects...)
			ctx := context.Background()
			result, err := r.handleCancellation(ctx, ib)
			if err != nil {
				t.Fatal(err)
			}
			if tr != nil {
				if ib.Status.TerminalResult != nil || ib.Status.CompletionTime != nil || result.RequeueAfter == 0 {
					t.Fatal("cancellation finalized active execution")
				}
				if err := r.Get(ctx, client.ObjectKeyFromObject(tr), tr); err != nil {
					t.Fatal(err)
				}
				if !tr.IsCancelled() {
					t.Fatal("task not cancelled")
				}
				now := metav1.Now()
				tr.Status.CompletionTime = &now
				tr.Status.Conditions[0].Status = corev1.ConditionFalse
				tr.Status.Conditions[0].Reason = string(tekton.TaskRunReasonCancelled)
				if err := r.Status().Update(ctx, tr); err != nil {
					t.Fatal(err)
				}
				if _, err := r.handleCancellation(ctx, ib); err != nil {
					t.Fatal(err)
				}
			}
			if ib.Status.TerminalResult == nil || ib.Status.TerminalResult.Phase != phaseCancelled {
				t.Fatalf("no cancelled result: %+v", ib.Status)
			}
		})
	}
}

// A gate must distinguish "nothing downloaded" from "not measured", so zero is
// recorded and anything unmeasured or invalid stays absent.
func TestBuildCostFromBuildTask(t *testing.T) {
	for _, tc := range []struct {
		name, timing string
		want         *api.BuildCost
	}{
		{"measured", `{"setup_s":2,"build_s":90,"post_build_s":8,"total_s":100,"artifact_bytes":734003200,"downloaded_bytes":0,"peak_workspace_bytes":4294967296}`,
			&api.BuildCost{ArtifactBytes: new(int64(734003200)), DownloadedBytes: new(int64(0)), PeakWorkspaceBytes: new(int64(4294967296))}},
		{"unmeasured", `{"setup_s":2,"build_s":90,"post_build_s":8,"total_s":100,"artifact_bytes":734003200,"downloaded_bytes":null,"peak_workspace_bytes":-1}`,
			&api.BuildCost{ArtifactBytes: new(int64(734003200))}},
		{"timing without cost", `{"setup_s":2,"build_s":90,"post_build_s":8,"total_s":100}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			ib.Spec.Flash = nil
			build := resultTask("build-image", "Succeeded", map[string]string{"build-timing": tc.timing})
			pr := resultPipeline(ib, "Succeeded", build)
			r := newTestReconciler(ib, pr, build)
			if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ib.Status.Cost, tc.want) {
				got, _ := json.Marshal(ib.Status.Cost)
				want, _ := json.Marshal(tc.want)
				t.Fatalf("cost = %s, want %s", got, want)
			}
		})
	}
}

func TestExpiryPreservesTerminalResult(t *testing.T) {
	for _, phase := range []string{phaseCompleted, phaseFailed, phaseCancelled} {
		t.Run(phase, func(t *testing.T) {
			ib := terminalBuild()
			ib.Status.PipelineRunName = ""
			r := newTestReconciler(ib)
			ctx := context.Background()
			if err := r.updateStatus(ctx, ib, phase, "original"); err != nil {
				t.Fatal(err)
			}
			original := ib.Status.TerminalResult.DeepCopy()
			if err := r.updateStatus(ctx, ib, api.ImageBuildPhaseExpired, "expired"); err != nil {
				t.Fatal(err)
			}
			if ib.Status.Phase != api.ImageBuildPhaseExpired || !reflect.DeepEqual(original, ib.Status.TerminalResult) {
				t.Fatal("expiry modified terminal record")
			}
		})
	}
}

func TestPipelineCancellationSettlement(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancelled", true: "completed before cancellation"}[success], func(t *testing.T) {
			ib := terminalBuild()
			ib.Annotations = map[string]string{terminal.CancellationAnnotation: "true"}
			child := resultTask("build-image", "Running", map[string]string{"IMAGE_URL": "registry/published"})
			pr := resultPipeline(ib, "Running", child)
			pr.Status.CompletionTime = nil
			r := newTestReconciler(ib, pr, child)
			ctx := context.Background()
			result, err := r.handleCancellation(ctx, ib)
			if err != nil {
				t.Fatal(err)
			}
			if result.RequeueAfter == 0 || ib.Status.TerminalResult != nil {
				t.Fatal("pipeline cancelled before settlement")
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(pr), pr); err != nil {
				t.Fatal(err)
			}
			if !pr.IsCancelled() {
				t.Fatal("pipeline intent missing")
			}
			now := metav1.Now()
			pr.Status.CompletionTime = &now
			pr.Status.Conditions[0].Reason = string(tekton.PipelineRunReasonCancelled)
			if success {
				pr.Status.Conditions[0].Status = corev1.ConditionTrue
			}
			if err := r.Status().Update(ctx, pr); err != nil {
				t.Fatal(err)
			}
			// A terminal parent must not hide a still-active child during cancellation.
			if result, err := r.handleCancellation(ctx, ib); err != nil || result.RequeueAfter == 0 {
				t.Fatalf("active child: %v %v", result, err)
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(child), child); err != nil {
				t.Fatal(err)
			}
			child.Status.CompletionTime = &now
			child.Status.Conditions[0].Status = corev1.ConditionFalse
			if err := r.Status().Update(ctx, child); err != nil {
				t.Fatal(err)
			}
			if _, err := r.handleCancellation(ctx, ib); err != nil {
				t.Fatal(err)
			}
			want := phaseCancelled
			if success {
				want = phaseCompleted
			}
			if ib.Status.TerminalResult == nil || ib.Status.TerminalResult.Phase != want || len(ib.Status.TerminalResult.Artifacts) != 1 {
				t.Fatalf("result: %+v", ib.Status.TerminalResult)
			}
		})
	}
}

// A finished build's results come from the run its outcome was decided on, so
// they survive the run being deleted before they are recorded.
func TestResultsSurviveRunDeletion(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		cancel       bool
		want         string
	}{
		{"succeeded", "Succeeded", false, phaseCompleted},
		{"failed", "Failed", false, phaseFailed},
		{"cancelled", string(tekton.PipelineRunReasonCancelled), false, phaseCancelled},
		{"succeeded before a cancel", "Succeeded", true, phaseCompleted},
		{"failed before a cancel", "Failed", true, phaseCancelled},
		{"stopped by a cancel", string(tekton.PipelineRunReasonCancelled), true, phaseCancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest := "sha256:" + strings.Repeat("a", 64)
			ib := terminalBuild()
			ib.Annotations = map[string]string{api.AnnotationTraceID: "trace"}
			if tc.cancel {
				ib.Annotations[terminal.CancellationAnnotation] = "true"
			}
			pr := resultPipeline(ib, tc.reason, resultTask("build-image", "Succeeded", nil))
			finished := metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
			pr.Status.CompletionTime = &finished
			pr.Status.Results = []tekton.PipelineRunResult{
				{Name: "container-image-url", Value: *tekton.NewStructuredValues("registry/container")},
				{Name: "container-image-digest", Value: *tekton.NewStructuredValues(digest)},
				{Name: "builder-image", Value: *tekton.NewStructuredValues("registry/builder")},
				{Name: "lease-id", Value: *tekton.NewStructuredValues("lease-42")},
			}
			// The run is deleted right after the read that decides the outcome: a
			// cancel lists it, a finishing build gets it from the cache.
			listRun := func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if runs, ok := list.(*tekton.PipelineRunList); ok {
					runs.Items = []tekton.PipelineRun{*pr.DeepCopy()}
					return nil
				}
				return c.List(ctx, list, opts...)
			}
			cached := []client.Object{ib}
			if !tc.cancel {
				cached = append(cached, pr)
			}
			created := 0
			r := newTestReconciler(cached...)
			r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
				List: listRun,
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					created++
					return c.Create(ctx, obj, opts...)
				},
			})
			r.APIReader = interceptor.NewClient(newTestReconciler(ib.DeepCopy()).Client.(client.WithWatch), interceptor.Funcs{List: listRun})

			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ib)}); err != nil {
				t.Fatal(err)
			}
			if err := r.Get(t.Context(), client.ObjectKeyFromObject(ib), ib); err != nil {
				t.Fatal(err)
			}
			result := ib.Status.TerminalResult
			if result == nil || result.Phase != tc.want {
				t.Fatalf("result = %+v, want phase %s", result, tc.want)
			}
			if want := []api.ArtifactStatus{{Kind: "container", URL: "registry/container", Digest: digest}}; !reflect.DeepEqual(result.Artifacts, want) {
				t.Errorf("artifacts = %+v, want %+v", result.Artifacts, want)
			}
			if !result.CompletedAt.Equal(&finished) {
				t.Errorf("completed at %s, want the run's %s", result.CompletedAt, finished)
			}
			if ib.Status.BuilderImageUsed != "registry/builder" || ib.Status.LeaseID != "lease-42" {
				t.Errorf("builder = %q, lease = %q", ib.Status.BuilderImageUsed, ib.Status.LeaseID)
			}
			if created != 0 {
				t.Errorf("a finished build created %d objects", created)
			}
		})
	}
}

// A cancel must see a run the cache does not hold yet: once the build is
// Cancelled, nothing stops that run.
func TestCancellationSeesUncachedRun(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		t.Run(map[bool]string{true: "recorded", false: "not recorded"}[recorded], func(t *testing.T) {
			ib := terminalBuild()
			pr := resultPipeline(ib, "Running")
			pr.Status.CompletionTime = nil
			if !recorded {
				ib.Status.PipelineRunName = ""
			}
			r := newTestReconciler(ib)
			stopped := ""
			r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if run, ok := obj.(*tekton.PipelineRun); ok && run.IsCancelled() {
						stopped = run.Name
						return nil
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			})
			r.APIReader = newTestReconciler(ib.DeepCopy(), pr).Client

			result, err := r.handleCancellation(t.Context(), ib)
			if err != nil {
				t.Fatal(err)
			}
			if stopped != pr.Name || result.RequeueAfter == 0 || ib.Status.TerminalResult != nil {
				t.Fatalf("stopped %q, result %+v, terminal %+v", stopped, result, ib.Status.TerminalResult)
			}
		})
	}
}

// Tekton keeps writing a running PipelineRun, so the copy a cancel read can be
// out of date when it stops the run. The run is still stopped, and keeps what
// Tekton wrote.
func TestCancellationDuringTektonWrite(t *testing.T) {
	ib := terminalBuild()
	pr := resultPipeline(ib, "Running")
	pr.Status.CompletionTime = nil
	r := newTestReconciler(ib, pr)
	r.APIReader = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			runs, ok := list.(*tekton.PipelineRunList)
			if !ok {
				return nil
			}
			written := runs.Items[0].DeepCopy()
			now := metav1.Now()
			written.Status.StartTime = &now
			return c.Status().Update(ctx, written)
		},
	})

	if _, err := r.handleCancellation(t.Context(), ib); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(t.Context(), client.ObjectKeyFromObject(pr), pr); err != nil {
		t.Fatal(err)
	}
	if !pr.IsCancelled() || pr.Status.StartTime == nil {
		t.Fatalf("spec.status = %q, startTime = %v, want the run cancelled and Tekton's write kept", pr.Spec.Status, pr.Status.StartTime)
	}
}

func TestCancellationSelectsLatestPipelineRun(t *testing.T) {
	ib := terminalBuild()
	ib.Status.PipelineRunName = ""
	old := &tekton.PipelineRun{ObjectMeta: metav1.ObjectMeta{
		Name: "old", Namespace: ib.Namespace, CreationTimestamp: metav1.NewTime(time.Unix(1, 0)),
		Labels: map[string]string{api.LabelImageBuildName: ib.Name},
	}}
	latest := &tekton.PipelineRun{ObjectMeta: metav1.ObjectMeta{
		Name: "latest", Namespace: ib.Namespace, CreationTimestamp: metav1.NewTime(time.Unix(2, 0)),
		Labels: map[string]string{api.LabelImageBuildName: ib.Name},
	}}
	r := newTestReconciler(ib, old, latest)

	if _, err := r.handleCancellation(context.Background(), ib); err != nil {
		t.Fatal(err)
	}
	if ib.Status.PipelineRunName != latest.Name {
		t.Fatalf("PipelineRunName = %q, want %q", ib.Status.PipelineRunName, latest.Name)
	}
}

func TestOCIRepoProvenanceFromBuildPod(t *testing.T) {
	ref := "quay.io/org/rpms:v1"
	digest := "sha256:" + strings.Repeat("b", 64)
	reported := "quay.io/org/rpms@" + digest
	for _, tc := range []struct {
		name, spec, reported, stage, want string
		missingPod, init, podReadError    bool
	}{
		{name: "default cluster", spec: ref},
		{name: "pinned input", spec: ref + "@sha256:" + strings.Repeat("a", 64)},
		{name: "node digest", spec: ref, reported: reported},
		{name: "qualified node ref with digest-like host", spec: ref, reported: "sha256:5000/org/rpms@" + digest},
		{name: "bare node digest", spec: ref, reported: digest, want: reported},
		{name: "bare digest with pinned spec", spec: ref + "@sha256:" + strings.Repeat("a", 64), reported: digest, want: reported},
		{name: "bare digest with registry port", spec: "registry.example.com:5000/org/rpms@sha256:" + strings.Repeat("a", 64), reported: digest, want: "registry.example.com:5000/org/rpms@" + digest},
		{name: "bare digest with short spec", spec: "org/rpms:v1", reported: digest, want: "org/rpms@" + digest},
		{name: "init container", spec: ref, reported: reported, init: true},
		{name: "deleted pod", spec: ref, missingPod: true},
		{name: "pod read failure", spec: ref, reported: reported, podReadError: true, want: ref},
		{name: "other task ignored", spec: ref, reported: reported, stage: "flash-image"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			ib.Spec.Flash = nil
			ib.Spec.AIB = &api.AIBSpec{OCIRepoImages: []string{tc.spec}}
			stage := tc.stage
			if stage == "" {
				stage = "build-image"
			}
			tr := resultTask(stage, "Succeeded", nil)
			tr.Status.PodName = "build-pod"
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: tr.Status.PodName, Namespace: ib.Namespace}}
			status := corev1.ContainerStatus{Name: "step-build-image", VolumeMounts: []corev1.VolumeMountStatus{{Name: "oci-repo", VolumeStatus: &corev1.VolumeStatus{Image: &corev1.ImageVolumeStatus{ImageRef: tc.reported}}}}}
			if tc.init {
				pod.Status.InitContainerStatuses = []corev1.ContainerStatus{status}
			} else {
				pod.Status.ContainerStatuses = []corev1.ContainerStatus{status}
			}
			pr := resultPipeline(ib, "Succeeded", tr)
			objects := []client.Object{ib, tr, pr}
			if !tc.missingPod {
				objects = append(objects, pod)
			}
			r := newTestReconciler(objects...)
			if tc.podReadError {
				r.APIReader = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, isPod := obj.(*corev1.Pod); isPod {
							return errors.New("pod read failed")
						}
						return c.Get(ctx, key, obj, opts...)
					},
				})
			}
			if err := r.collectResults(t.Context(), ib, pr); err != nil {
				t.Fatal(err)
			}
			want := tc.spec
			if tc.reported != "" && stage == "build-image" {
				want = tc.reported
			}
			if tc.want != "" {
				want = tc.want
			}
			if got := ib.Status.OCIRepoImagesUsed; len(got) != 1 || got[0] != want {
				t.Fatalf("provenance = %v, want %q", got, want)
			}
			if ib.Spec.GetOCIRepoImages()[0] != tc.spec {
				t.Fatal("provenance changed input spec")
			}
		})
	}
}
