package imagebuild

import (
	"reflect"
	"slices"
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

// Only a run that was given a seed, and whose build task never got its pod
// started, makes way for one without the seed. The seed plays no part in any
// other failure, and a TaskRun that is gone does not say what failed.
func TestRestartsWithoutSeed(t *testing.T) {
	reasons := map[tekton.TaskRunReason]bool{
		tekton.TaskRunReasonImagePullFailed:            true,
		tekton.TaskRunReasonPodCreationFailed:          true,
		tekton.TaskRunReasonCreateContainerConfigError: false,
		tekton.TaskRunReasonStepFailed:                 false,
		tekton.TaskRunReasonFailed:                     false,
		tekton.TaskRunReasonTimedOut:                   false,
		tekton.TaskRunReasonCancelled:                  false,
		tekton.TaskRunReasonPodEvicted:                 false,
		// Another task of the run failed.
		tekton.TaskRunReasonSuccessful: false,
	}
	for name, ref := range map[string]string{"seed": "registry/builds/aib-seed@sha256:1", "no seed": ""} {
		run := testRun("p", 0, "Failed", "")
		run.Spec.Params = tekton.Params{stringParam("seed-ref", ref), stringParam("seed-publish-ref", "registry/builds/aib-seed:t")}
		for reason, unusable := range reasons {
			t.Run(name+"/"+string(reason), func(t *testing.T) {
				want := unusable && ref != ""
				if got := restartsWithoutSeed(&run, resultTask("build-image", string(reason), nil)); got != want {
					t.Fatalf("restartsWithoutSeed = %t, want %t", got, want)
				}
			})
		}
		t.Run(name+"/no TaskRun", func(t *testing.T) {
			if restartsWithoutSeed(&run, nil) {
				t.Fatal("restartsWithoutSeed = true, want false")
			}
		})
	}
}

// An unfinished build may move anywhere, a finished one only to Expired.
func TestCanTransition(t *testing.T) {
	expired := api.ImageBuildPhaseExpired
	unfinished := []string{"", api.ImageBuildPhasePending, phaseUploading, phaseBuilding}
	finished := []string{phaseCompleted, phaseFailed, phaseCancelled, expired}
	for _, to := range slices.Concat(unfinished, finished) {
		for _, from := range unfinished {
			if !canTransition(from, to) {
				t.Errorf("canTransition(%q -> %q) = false, want true", from, to)
			}
		}
		for _, from := range finished {
			if got, want := canTransition(from, to), to == expired; got != want {
				t.Errorf("canTransition(%q -> %q) = %t, want %t", from, to, got, want)
			}
		}
	}
}

func TestPlanCancellation(t *testing.T) {
	type want struct {
		run       string
		stopRuns  []string
		stopTasks []string
		phase     string
	}
	build := func(phase, run string) *api.ImageBuild {
		return &api.ImageBuild{
			ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "test-ns"},
			Status:     api.ImageBuildStatus{Phase: phase, PipelineRunName: run},
		}
	}
	cancelled := string(tekton.PipelineRunReasonCancelled)
	cases := []struct {
		name  string
		build *api.ImageBuild
		runs  []tekton.PipelineRun
		tasks []tekton.TaskRun
		want  want
	}{{
		name:  "nothing has run yet",
		build: build("Pending", ""),
		want:  want{phase: phaseCancelled},
	}, {
		name:  "takes the newest run when none is recorded, and stops it",
		build: build(phaseBuilding, ""),
		runs:  []tekton.PipelineRun{testRun("new", 1, "Running", ""), testRun("old", 0, "Failed", "")},
		want:  want{run: "new", stopRuns: []string{"new"}, phase: phaseBuilding},
	}, {
		name:  "a run already asked to cancel is not asked again",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Running", tekton.PipelineRunSpecStatusCancelled)},
		want:  want{run: "p", phase: phaseBuilding},
	}, {
		name:  "stops unfinished task runs only",
		build: build("Pending", ""),
		tasks: []tekton.TaskRun{*resultTask("source", "Running", nil), *resultTask("done", "Succeeded", nil)},
		want:  want{stopTasks: []string{"source"}, phase: "Pending"},
	}, {
		name:  "waits for the tasks of a run that has stopped",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, cancelled, tekton.PipelineRunSpecStatusCancelled)},
		tasks: []tekton.TaskRun{*resultTask("build-image", "Running", nil)},
		want:  want{run: "p", stopTasks: []string{"build-image"}, phase: phaseBuilding},
	}, {
		name:  "a run that stopped is cancelled",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, cancelled, tekton.PipelineRunSpecStatusCancelled)},
		want:  want{run: "p", phase: phaseCancelled},
	}, {
		name:  "a run that succeeded before the cancel completes the build",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Succeeded", "")},
		want:  want{run: "p", phase: phaseCompleted},
	}, {
		name:  "so does one the build has not recorded",
		build: build(phaseBuilding, ""),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Succeeded", "")},
		want:  want{run: "p", phase: phaseCompleted},
	}, {
		name:  "a failed run is cancelled",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Failed", "")},
		want:  want{run: "p", phase: phaseCancelled},
	}, {
		name:  "only the build's own run can complete it",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("p", 0, "Failed", ""), testRun("q", 1, "Succeeded", "")},
		want:  want{run: "p", phase: phaseCancelled},
	}, {
		name:  "a recorded run that is gone leaves nothing to complete",
		build: build(phaseBuilding, "p"),
		runs:  []tekton.PipelineRun{testRun("q", 1, "Succeeded", "")},
		want:  want{phase: phaseCancelled},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := planCancellation(tc.build, tc.runs, tc.tasks)
			got := want{phase: plan.phase}
			if plan.run != nil {
				got.run = plan.run.Name
			}
			for _, pr := range plan.stopRuns {
				got.stopRuns = append(got.stopRuns, pr.Name)
			}
			for _, tr := range plan.stopTasks {
				got.stopTasks = append(got.stopTasks, tr.Name)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("planCancellation = %+v, want %+v", got, tc.want)
			}
		})
	}
}
