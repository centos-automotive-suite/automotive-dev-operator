package imagebuild

import (
	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	tekton "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
)

// Decisions of the ImageBuild phase machine. They work on objects the
// reconciler has already read and do no I/O: the reconciler gathers their
// input and performs the writes they call for, so they test without a client.

// runPhase is the phase a build's PipelineRun calls for: Building while it
// runs, then Completed, Cancelled or Failed. A run that succeeded is Completed
// even when a cancel was asked of it too late.
func runPhase(pr *tekton.PipelineRun) string {
	switch {
	case !isPipelineRunCompleted(pr):
		return phaseBuilding
	case isPipelineRunSuccessful(pr):
		return phaseCompleted
	case pr.IsCancelled() || pr.IsGracefullyCancelled() || pipelineCancelled(pr):
		return phaseCancelled
	default:
		return phaseFailed
	}
}

// restartsWithoutSeed reports whether a build whose run failed starts again
// without the seed that run was given: a build needs no seed, but a node that
// cannot pull or mount the seed's image never starts the build step. Tekton
// gives the same reasons for the pod's other images. They are not told apart: a
// seed exists only for an AIB image that has built before, so another image is
// rarely at fault, and then the second run fails and says so. A missing
// ConfigMap or Secret (CreateContainerConfigError) is never the seed's fault.
// buildTask is nil when the run has none.
func restartsWithoutSeed(run *tekton.PipelineRun, buildTask *tekton.TaskRun) bool {
	if buildTask == nil || seedMount(seedFromParams(run.Spec.Params)) == "" {
		return false
	}
	switch tekton.TaskRunReason(buildTask.Status.GetCondition(conditionSucceeded).GetReason()) {
	case tekton.TaskRunReasonImagePullFailed, tekton.TaskRunReasonPodCreationFailed:
		return true
	default:
		return false
	}
}

// canTransition reports whether a build may move from phase from to phase to. A
// finished build can only expire.
func canTransition(from, to string) bool {
	return to == api.ImageBuildPhaseExpired || !isTerminalPhase(from)
}

// cancellation is what one reconcile of a build being cancelled does.
type cancellation struct {
	// run is the build's PipelineRun: the one it records, or the newest when it
	// records none yet. It is nil when there is no such run.
	run *tekton.PipelineRun
	// stopRuns and stopTasks are unfinished and not yet asked to cancel.
	stopRuns  []*tekton.PipelineRun
	stopTasks []*tekton.TaskRun
	// phase is where the build goes. It keeps its phase until everything started
	// for it has stopped. Then it is Completed if its run succeeded before the
	// cancel reached it, else Cancelled.
	phase string
}

// planCancellation works out how to cancel ib from the runs and tasks started
// for it. The pointers it returns point into runs and tasks.
func planCancellation(ib *api.ImageBuild, runs []tekton.PipelineRun, tasks []tekton.TaskRun) cancellation {
	plan := cancellation{run: trackedRun(ib, runs)}
	active := false
	for i := range runs {
		if pr := &runs[i]; !isPipelineRunCompleted(pr) {
			active = true
			if !pr.IsCancelled() {
				plan.stopRuns = append(plan.stopRuns, pr)
			}
		}
	}
	for i := range tasks {
		if tr := &tasks[i]; !isTaskRunCompleted(tr) {
			active = true
			if !tr.IsCancelled() {
				plan.stopTasks = append(plan.stopTasks, tr)
			}
		}
	}
	switch {
	case active:
		plan.phase = ib.Status.Phase
	case plan.run != nil && runPhase(plan.run) == phaseCompleted:
		plan.phase = phaseCompleted
	default:
		plan.phase = phaseCancelled
	}
	return plan
}

func trackedRun(ib *api.ImageBuild, runs []tekton.PipelineRun) *tekton.PipelineRun {
	if ib.Status.PipelineRunName == "" && len(runs) > 0 {
		return latestPipelineRun(runs)
	}
	for i := range runs {
		if runs[i].Name == ib.Status.PipelineRunName {
			return &runs[i]
		}
	}
	return nil
}
