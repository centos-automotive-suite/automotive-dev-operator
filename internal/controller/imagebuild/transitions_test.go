package imagebuild

import (
	"reflect"
	"testing"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	tekton "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	knative "knative.dev/pkg/apis/duck/v1"
)

var runEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// testRun returns a PipelineRun created minute minutes after runEpoch, in the
// given state: Running, Succeeded, Failed or Cancelled (Tekton's reason for a
// run it stopped). specStatus is what was asked of the run ("" for nothing).
func testRun(name string, minute int, state string, specStatus tekton.PipelineRunSpecStatus) tekton.PipelineRun {
	pr := tekton.PipelineRun{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: "test-ns",
		CreationTimestamp: metav1.NewTime(runEpoch.Add(time.Duration(minute) * time.Minute)),
	}}
	pr.Spec.Status = specStatus
	condition := corev1.ConditionFalse
	switch state {
	case "Running":
		condition = corev1.ConditionUnknown
	case "Succeeded":
		condition = corev1.ConditionTrue
	}
	if state != "Running" {
		done := metav1.NewTime(runEpoch.Add(time.Hour))
		pr.Status.CompletionTime = &done
	}
	pr.Status.Conditions = knative.Conditions{{Type: conditionSucceeded, Status: condition, Reason: state}}
	return pr
}

func TestRunPhase(t *testing.T) {
	cases := []struct {
		name string
		run  tekton.PipelineRun
		want string
	}{
		{"running", testRun("p", 0, "Running", ""), phaseBuilding},
		{"running while a cancel lands", testRun("p", 0, "Running", tekton.PipelineRunSpecStatusCancelled), phaseBuilding},
		{"succeeded", testRun("p", 0, "Succeeded", ""), phaseCompleted},
		{"succeeded before a cancel landed", testRun("p", 0, "Succeeded", tekton.PipelineRunSpecStatusCancelled), phaseCompleted},
		{"failed", testRun("p", 0, "Failed", ""), phaseFailed},
		{"stopped by Tekton", testRun("p", 0, string(tekton.PipelineRunReasonCancelled), ""), phaseCancelled},
		{"failed after a cancel", testRun("p", 0, "Failed", tekton.PipelineRunSpecStatusCancelled), phaseCancelled},
		{"failed after a graceful cancel", testRun("p", 0, "Failed", tekton.PipelineRunSpecStatusCancelledRunFinally), phaseCancelled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runPhase(&tc.run); got != tc.want {
				t.Fatalf("runPhase = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCanTransition(t *testing.T) {
	expired := api.ImageBuildPhaseExpired
	settled := &api.BuildTerminalResult{}
	cases := []struct {
		name string
		from api.ImageBuildStatus
		to   string
		want bool
	}{
		{"pending starts building", api.ImageBuildStatus{Phase: "Pending"}, phaseBuilding, true},
		{"building completes", api.ImageBuildStatus{Phase: phaseBuilding}, phaseCompleted, true},
		{"building is cancelled", api.ImageBuildStatus{Phase: phaseBuilding}, phaseCancelled, true},
		{"a settled result is final", api.ImageBuildStatus{Phase: phaseCompleted, TerminalResult: settled}, phaseFailed, false},
		{"a settled result still expires", api.ImageBuildStatus{Phase: phaseCompleted, TerminalResult: settled}, expired, true},
		{"cancelled stays cancelled", api.ImageBuildStatus{Phase: phaseCancelled}, phaseCompleted, false},
		{"cancelled may be rewritten", api.ImageBuildStatus{Phase: phaseCancelled}, phaseCancelled, true},
		{"cancelled expires", api.ImageBuildStatus{Phase: phaseCancelled}, expired, true},
		{"expired stays expired", api.ImageBuildStatus{Phase: expired}, phaseBuilding, false},
		{"expired may be rewritten", api.ImageBuildStatus{Phase: expired}, expired, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canTransition(&tc.from, tc.to); got != tc.want {
				t.Fatalf("canTransition(%q -> %q) = %t, want %t", tc.from.Phase, tc.to, got, tc.want)
			}
		})
	}
}

func TestPlanCancellation(t *testing.T) {
	type want struct {
		track     string
		stopRuns  []string
		stopTasks []string
		next      cancelNext
		succeeded string
	}
	build := func(phase, run string) *api.ImageBuild {
		return &api.ImageBuild{
			ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "test-ns"},
			Status:     api.ImageBuildStatus{Phase: phase, PipelineRunName: run},
		}
	}
	cases := []struct {
		name  string
		build *api.ImageBuild
		runs  []tekton.PipelineRun
		tasks []tekton.TaskRun
		want  want
	}{{
		name:  "nothing has run yet",
		build: build("Pending", ""),
		want:  want{next: cancelDone},
	}, {
		name:  "records the newest run and stops it",
		build: build(phaseBuilding, ""),
		runs:  []tekton.PipelineRun{testRun("new", 1, "Running", ""), testRun("old", 0, "Failed", "")},
		want:  want{track: "new", stopRuns: []string{"new"}, next: cancelWaiting},
	}, {
		name:  "a run already asked to cancel is not asked again",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Running", tekton.PipelineRunSpecStatusCancelled)},
		want:  want{next: cancelWaiting},
	}, {
		name:  "a run listed twice is stopped once",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Running", ""), testRun("p", 0, "Running", "")},
		want:  want{stopRuns: []string{"p"}, next: cancelWaiting},
	}, {
		name:  "stops unfinished task runs only",
		build: build("Pending", ""),
		tasks: []tekton.TaskRun{*resultTask("source", "Running", nil), *resultTask("done", "Succeeded", nil)},
		want:  want{stopTasks: []string{"source"}, next: cancelWaiting},
	}, {
		name:  "a run that succeeded before the cancel completes the build",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Succeeded", "")},
		want:  want{next: cancelTooLate, succeeded: "p"},
	}, {
		name:  "a newly recorded run that succeeded completes the build",
		build: build(phaseBuilding, ""),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Succeeded", "")},
		want:  want{track: "p", next: cancelTooLate, succeeded: "p"},
	}, {
		name:  "a failed run is cancelled",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Failed", "")},
		want:  want{next: cancelDone},
	}, {
		name:  "only the build's own run can complete it",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Failed", ""), testRun("q", 1, "Succeeded", "")},
		want:  want{next: cancelDone},
	}, {
		name:  "only a building build can complete",
		build: build(phaseUploading, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Succeeded", "")},
		want:  want{next: cancelDone},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := planCancellation(tc.build, tc.runs, tc.tasks)
			got := want{track: plan.track, next: plan.next}
			for _, pr := range plan.stopRuns {
				got.stopRuns = append(got.stopRuns, pr.Name)
			}
			for _, tr := range plan.stopTasks {
				got.stopTasks = append(got.stopTasks, tr.Name)
			}
			if plan.succeeded != nil {
				got.succeeded = plan.succeeded.Name
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("planCancellation = %+v, want %+v", got, tc.want)
			}
		})
	}
}
