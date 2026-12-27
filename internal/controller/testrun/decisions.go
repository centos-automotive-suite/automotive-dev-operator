package testrun

import (
	"cmp"
	"fmt"
	"strconv"
	"time"

	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	"knative.dev/pkg/apis"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/jumpstarter"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
)

// Decisions of the TestRun phase machine. They work on objects the reconciler
// has already read and do no I/O, so they test without a client.

// runID names everything started for a run: its TaskRun and the lease it
// creates. Being made of the UID, it never names what belonged to a deleted run
// of the same name.
func runID(run *automotivev1alpha1.TestRun) string {
	return "testrun-" + string(run.UID)
}

// planRun looks up what the run's spec leaves to the OperatorConfig. An error
// means that the run cannot start.
func planRun(run *automotivev1alpha1.TestRun, config *automotivev1alpha1.OperatorConfig) (tasks.TestRunPlan, error) {
	flash := run.Spec.Jumpstarter
	mapping := config.Spec.Jumpstarter.TargetMapping(run.Spec.Target)
	selector := cmp.Or(flash.ExporterSelector, mapping.Selector)
	if selector == "" && flash.LeaseName == "" {
		return tasks.TestRunPlan{}, fmt.Errorf("the OperatorConfig's jumpstarter.targetMappings has no selector for target %q; "+
			"add one or set the run's jumpstarter.exporterSelector", run.Spec.Target)
	}
	return tasks.TestRunPlan{
		Spec:        run.Spec,
		LeaseID:     cmp.Or(flash.LeaseName, runID(run)),
		LeaseTags:   jumpstarter.BuildLeaseTags(config.Spec.Jumpstarter.GetDefaultLeaseTags(), run.Name, flash.LeaseTags),
		Selector:    selector,
		FlashCmd:    cmp.Or(flash.FlashCmd, mapping.FlashCmd),
		Boot:        mapping.Test.WithDefaults(),
		BoardWait:   time.Duration(config.Spec.Tests.GetBoardWaitMinutes()) * time.Minute,
		RunnerImage: config.Spec.GetTestRunnerImage(),
	}, nil
}

func buildConfig(config *automotivev1alpha1.OperatorConfig) *tasks.BuildConfig {
	buildConfig := &tasks.BuildConfig{
		GitCloneImage:       config.Spec.GetImages().GetGitCloneImage(),
		FlashTimeoutMinutes: config.Spec.OSBuilds.GetFlashTimeoutMinutes(),
	}
	controllerutils.ApplyTrustedCABundleFromOSBuilds(buildConfig, config.Spec.OSBuilds)
	return buildConfig
}

// observe returns the run's status as its TaskRun has it.
func observe(run *automotivev1alpha1.TestRun, tr *tektonv1.TaskRun) automotivev1alpha1.TestRunStatus {
	status := *run.Status.DeepCopy()
	status.TaskRunName = tr.Name
	status.StartTime = tr.CreationTimestamp.DeepCopy()
	if status.Lease == nil && run.Spec.Jumpstarter.LeaseName == "" {
		status.Lease = &automotivev1alpha1.TestRunLease{ID: runID(run), State: automotivev1alpha1.TestRunLeaseHeld}
	}
	status.Steps = stepsReached(tr)
	if !tr.IsDone() {
		status.Phase, status.Message = progress(tr, status.Steps)
		return status
	}
	status.Phase, status.Message = verdict(tr)
	status.CompletionTime = tr.Status.CompletionTime.DeepCopy()
	// Tekton publishes results only once the TaskRun is done.
	status.Exporter = terminal.TaskResult(tr, tasks.TestRunResultExporter)
	status.SuiteCommit = terminal.TaskResult(tr, tasks.TestRunResultSuiteCommit)
	if millis, err := strconv.ParseInt(terminal.TaskResult(tr, tasks.TestRunResultBootMillis), 10, 64); err == nil {
		status.Measurements = &automotivev1alpha1.TestRunMeasurements{BootMillis: &millis}
	}
	return status
}

// stepsReached returns the steps that a run has reached. All steps of a pod
// start together and wait for their turn, so a step begins when the one before
// it ends. A step that fails is the last one that ran.
func stepsReached(tr *tektonv1.TaskRun) []automotivev1alpha1.TestRunStep {
	var steps []automotivev1alpha1.TestRunStep
	for i, state := range tr.Status.Steps {
		step := automotivev1alpha1.TestRunStep{Name: state.Name}
		switch {
		case state.Running != nil:
			step.StartTime = state.Running.StartedAt
		case state.Terminated != nil:
			step.StartTime = state.Terminated.StartedAt
			step.CompletionTime = state.Terminated.FinishedAt.DeepCopy()
		default:
			return steps
		}
		if i > 0 {
			step.StartTime = *steps[i-1].CompletionTime
		} else if step.StartTime.Equal(&tr.CreationTimestamp) {
			// This is how Tekton dates the steps of a pod that it ended before
			// they started.
			return nil
		}
		steps = append(steps, step)
		if state.Terminated == nil || state.Terminated.ExitCode != 0 {
			return steps
		}
	}
	return steps
}

// progress is the phase of a run whose TaskRun is not done, with a message if
// the phase does not say it all.
func progress(tr *tektonv1.TaskRun, steps []automotivev1alpha1.TestRunStep) (automotivev1alpha1.TestRunPhase, string) {
	if len(steps) == 0 {
		return automotivev1alpha1.TestRunPending, whyPending(tr)
	}
	switch steps[len(steps)-1].Name {
	case tasks.TestRunStepClone:
		return automotivev1alpha1.TestRunPending, "fetching the suite"
	case tasks.TestRunStepLease:
		return automotivev1alpha1.TestRunWaitingForBoard, ""
	case tasks.TestRunStepFlash:
		return automotivev1alpha1.TestRunFlashing, ""
	case tasks.TestRunStepBoot:
		return automotivev1alpha1.TestRunBooting, ""
	default:
		return automotivev1alpha1.TestRunTesting, ""
	}
}

// whyPending is what Tekton says about a pod that has not started.
func whyPending(tr *tektonv1.TaskRun) string {
	condition := tr.Status.GetCondition(apis.ConditionSucceeded)
	switch tektonv1.TaskRunReason(condition.GetReason()) {
	case "", tektonv1.TaskRunReasonStarted, tektonv1.TaskRunReasonRunning:
		return ""
	default:
		return terminal.Bound(condition.GetMessage(), 1024)
	}
}

// verdict judges a finished TaskRun. Only a step that says so blames the image:
// whatever else goes wrong is an Error.
func verdict(tr *tektonv1.TaskRun) (automotivev1alpha1.TestRunPhase, string) {
	failure := terminal.TaskResult(tr, tasks.TestRunResultFailure)
	runError := terminal.TaskResult(tr, tasks.TestRunResultError)
	switch {
	case tr.IsSuccessful():
		return automotivev1alpha1.TestRunPassed, ""
	case failure != "":
		return automotivev1alpha1.TestRunFailed, terminal.Bound(failure, 1024)
	case runError != "":
		return automotivev1alpha1.TestRunError, terminal.Bound(runError, 1024)
	case tr.IsCancelled():
		return automotivev1alpha1.TestRunCancelled, "the run was cancelled"
	default:
		return automotivev1alpha1.TestRunError, terminal.Bound(tr.Status.GetCondition(apis.ConditionSucceeded).GetMessage(), 1024)
	}
}

// released returns the lease as the TaskRun that releases it has it.
func released(lease automotivev1alpha1.TestRunLease, tr *tektonv1.TaskRun) automotivev1alpha1.TestRunLease {
	switch {
	case !tr.IsDone():
		lease.State = automotivev1alpha1.TestRunLeaseReleasing
	case tr.IsSuccessful():
		lease.State = automotivev1alpha1.TestRunLeaseReleased
	default:
		lease.State = automotivev1alpha1.TestRunLeaseReleaseFailed
		lease.Message = terminal.Bound(cmp.Or(terminal.TaskResult(tr, tasks.TestRunResultError),
			tr.Status.GetCondition(apis.ConditionSucceeded).GetMessage()), 1024)
	}
	return lease
}
