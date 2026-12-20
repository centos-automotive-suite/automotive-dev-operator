package imagebuild

import (
	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	tekton "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
)

// Decisions of the ImageBuild phase machine. They work on objects the
// reconciler has already read and do no I/O: the reconciler gathers their
// input and performs the writes they call for, so they test without a client.

const msgBuildCancelled = "Build cancelled by user"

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

// canTransition reports whether a build whose stored status is from may move
// to phase to. Expiry always applies. Otherwise a settled terminal result is
// final, a cancelled build stays cancelled and an expired one stays expired.
func canTransition(from *api.ImageBuildStatus, to string) bool {
	switch {
	case to == api.ImageBuildPhaseExpired:
		return true
	case from.TerminalResult != nil:
		return false
	case from.Phase == phaseCancelled:
		return to == phaseCancelled
	default:
		return from.Phase != api.ImageBuildPhaseExpired
	}
}

// cancelNext is where a build being cancelled goes once its unfinished runs
// have been asked to stop.
type cancelNext int

const (
	// cancelWaiting: a run has not stopped yet, so look again shortly.
	cancelWaiting cancelNext = iota
	// cancelTooLate: the build's own run succeeded before the cancel reached
	// it, so the build completes.
	cancelTooLate
	// cancelDone: nothing runs any more and the build is Cancelled.
	cancelDone
)

// cancellation is what one reconcile of a build being cancelled does.
type cancellation struct {
	// track is the PipelineRun to record as the build's run: the newest one,
	// when none is recorded yet.
	track string
	// stopRuns and stopTasks are unfinished runs not yet asked to cancel.
	stopRuns  []*tekton.PipelineRun
	stopTasks []*tekton.TaskRun
	next      cancelNext
	// succeeded is the build's run when next is cancelTooLate.
	succeeded *tekton.PipelineRun
}

// planCancellation works out how to cancel ib from the runs started for it.
// A run may be listed more than once; its first copy counts. The returned
// pointers point into runs and tasks.
func planCancellation(ib *api.ImageBuild, runs []tekton.PipelineRun, tasks []tekton.TaskRun) cancellation {
	var plan cancellation
	tracked := ib.Status.PipelineRunName
	if tracked == "" && len(runs) > 0 {
		plan.track = latestPipelineRun(runs).Name
		tracked = plan.track
	}

	active := false
	seen := map[string]bool{}
	for i := range runs {
		pr := &runs[i]
		if seen[pr.Name] {
			continue
		}
		seen[pr.Name] = true
		if isPipelineRunCompleted(pr) {
			continue
		}
		active = true
		if !pr.IsCancelled() {
			plan.stopRuns = append(plan.stopRuns, pr)
		}
	}
	seen = map[string]bool{}
	for i := range tasks {
		tr := &tasks[i]
		if seen[tr.Name] {
			continue
		}
		seen[tr.Name] = true
		if isTaskRunCompleted(tr) {
			continue
		}
		active = true
		if !tr.IsCancelled() {
			plan.stopTasks = append(plan.stopTasks, tr)
		}
	}

	plan.next = cancelDone
	switch {
	case active:
		plan.next = cancelWaiting
	case ib.Status.Phase == phaseBuilding:
		for i := range runs {
			if runs[i].Name != tracked {
				continue
			}
			if runPhase(&runs[i]) == phaseCompleted {
				plan.next, plan.succeeded = cancelTooLate, &runs[i]
			}
			break
		}
	}
	return plan
}
