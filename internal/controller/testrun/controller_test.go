package testrun

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/events"
	"knative.dev/pkg/apis"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
)

const testID = "testrun-uid-1"

func newRun(change func(*api.TestRun)) *api.TestRun {
	run := &api.TestRun{
		ObjectMeta: metav1.ObjectMeta{Name: "smoke", Namespace: "ns", UID: "uid-1"},
		Spec: api.TestRunSpec{
			Image:          api.TestRunImage{Ref: "quay.io/org/disk@sha256:" + strings.Repeat("a", 64)},
			Target:         "ride4",
			Jumpstarter:    api.FlashSpec{ClientConfigSecretRef: "client", LeaseDuration: "03:00:00"},
			ReleaseLease:   api.ReleaseLeaseOnSuccess,
			TimeoutMinutes: 60,
		},
	}
	if change != nil {
		change(run)
	}
	return run
}

func newConfig() *api.OperatorConfig {
	return &api.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: controllerutils.OperatorNamespace()},
		Spec: api.OperatorConfigSpec{
			FeatureGates: map[string]bool{"TestRuns": true},
			Jumpstarter: &api.JumpstarterConfig{TargetMappings: map[string]api.JumpstarterTargetMapping{
				"ride4": {Selector: "board=ride4", FlashCmd: "flash it", Test: &api.BootCheckConfig{PowerDriver: "dutlink.power"}},
			}},
		},
	}
}

// done ends a TaskRun with the given results.
func done(tr *tektonv1.TaskRun, status corev1.ConditionStatus, message string, results map[string]string) {
	now := metav1.NewTime(time.Unix(1_800_000_000, 0))
	tr.Status.CompletionTime = &now
	tr.Status.SetCondition(&apis.Condition{Type: apis.ConditionSucceeded, Status: status, Message: message})
	for name, value := range results {
		tr.Status.Results = append(tr.Status.Results, tektonv1.TaskRunResult{Name: name, Type: tektonv1.ResultsTypeString, Value: *tektonv1.NewStructuredValues(value)})
	}
}

func TestVerdict(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      corev1.ConditionStatus
		message     string
		results     map[string]string
		cancelled   bool
		wantPhase   api.TestRunPhase
		wantMessage string
	}{
		{name: "passed", status: corev1.ConditionTrue, wantPhase: api.TestRunPassed},
		{name: "passed before the cancel reached it", status: corev1.ConditionTrue, cancelled: true, wantPhase: api.TestRunPassed},
		{name: "image failed", status: corev1.ConditionFalse, results: map[string]string{"failure": "no boot"}, wantPhase: api.TestRunFailed, wantMessage: "no boot"},
		{name: "could not judge", status: corev1.ConditionFalse, results: map[string]string{"error": "no board"}, wantPhase: api.TestRunError, wantMessage: "no board"},
		{name: "flash failed", status: corev1.ConditionFalse, message: "step-flash exited with code 1", wantPhase: api.TestRunError, wantMessage: "step-flash exited with code 1"},
		{name: "cancelled", status: corev1.ConditionFalse, message: "cancelled", cancelled: true, wantPhase: api.TestRunCancelled, wantMessage: "the run was cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &tektonv1.TaskRun{}
			if tc.cancelled {
				tr.Spec.Status = tektonv1.TaskRunSpecStatusCancelled
			}
			done(tr, tc.status, tc.message, tc.results)
			if phase, message := verdict(tr); phase != tc.wantPhase || message != tc.wantMessage {
				t.Errorf("verdict = %s, %q, want %s, %q", phase, message, tc.wantPhase, tc.wantMessage)
			}
		})
	}
}

// at is a time on the day of the tests.
func at(minute, second int) metav1.Time {
	return metav1.NewTime(time.Date(2026, 12, 24, 10, minute, second, 0, time.UTC))
}

// startingStep, runningStep and endedStep are step states as Tekton reports
// them: all steps of a pod start together, here at 10:01.
func startingStep(name string) tektonv1.StepState {
	return tektonv1.StepState{Name: name, ContainerState: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}}
}

func runningStep(name string) tektonv1.StepState {
	return tektonv1.StepState{Name: name, ContainerState: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at(1, 0)}}}
}

func endedStep(name string, end metav1.Time, exitCode int32) tektonv1.StepState {
	return tektonv1.StepState{Name: name, ContainerState: corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{StartedAt: at(1, 0), FinishedAt: end, ExitCode: exitCode},
	}}
}

func TestProgress(t *testing.T) {
	step := func(name string, start metav1.Time, end ...metav1.Time) api.TestRunStep {
		s := api.TestRunStep{Name: name, StartTime: start}
		if len(end) > 0 {
			s.CompletionTime = &end[0]
		}
		return s
	}
	for _, tc := range []struct {
		name            string
		reason, message string // of the TaskRun
		states          []tektonv1.StepState
		wantPhase       api.TestRunPhase
		wantMessage     string
		wantSteps       []api.TestRunStep
	}{
		{name: "no pod yet", wantPhase: api.TestRunPending},
		{name: "accepted by Tekton", reason: "Started", message: "Not all Steps in the Task have finished executing", wantPhase: api.TestRunPending},
		{name: "over quota", reason: "ExceededResourceQuota", message: "exceeded quota: pods", wantPhase: api.TestRunPending, wantMessage: "exceeded quota: pods"},
		{name: "image cannot be pulled", reason: "PullImageFailed", message: "back-off pulling image", states: []tektonv1.StepState{startingStep("lease"), startingStep("boot")},
			wantPhase: api.TestRunPending, wantMessage: "back-off pulling image"},
		{name: "fetching the suite", reason: "Running", message: "Not all Steps", states: []tektonv1.StepState{runningStep("clone"), runningStep("lease"), runningStep("boot"), runningStep("suite")},
			wantPhase: api.TestRunPending, wantMessage: "fetching the suite", wantSteps: []api.TestRunStep{step("clone", at(1, 0))}},
		{name: "waiting for a board", reason: "Running", message: "Not all Steps", states: []tektonv1.StepState{endedStep("clone", at(1, 5), 0), runningStep("lease"), runningStep("flash"), runningStep("boot")},
			wantPhase: api.TestRunWaitingForBoard, wantSteps: []api.TestRunStep{step("clone", at(1, 0), at(1, 5)), step("lease", at(1, 5))}},
		{name: "flashing", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), runningStep("flash"), runningStep("boot")},
			wantPhase: api.TestRunFlashing, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("flash", at(3, 0))}},
		{name: "booting", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), endedStep("flash", at(9, 0), 0), runningStep("boot"), runningStep("suite")},
			wantPhase: api.TestRunBooting, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("flash", at(3, 0), at(9, 0)), step("boot", at(9, 0))}},
		{name: "booting without a flash", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), runningStep("boot")},
			wantPhase: api.TestRunBooting, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("boot", at(3, 0))}},
		{name: "testing", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), endedStep("boot", at(4, 0), 0), runningStep("suite")},
			wantPhase: api.TestRunTesting, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("boot", at(3, 0), at(4, 0)), step("suite", at(4, 0))}},
		{name: "every step ended", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), endedStep("boot", at(4, 0), 0)},
			wantPhase: api.TestRunBooting, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("boot", at(3, 0), at(4, 0))}},
		{name: "steps after a failed one never ran", states: []tektonv1.StepState{endedStep("lease", at(3, 0), 0), endedStep("flash", at(9, 0), 1), endedStep("boot", at(9, 0), 1)},
			wantPhase: api.TestRunFlashing, wantSteps: []api.TestRunStep{step("lease", at(1, 0), at(3, 0)), step("flash", at(3, 0), at(9, 0))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: at(0, 0)}}
			tr.Status.Steps = tc.states
			if tc.reason != "" {
				tr.Status.SetCondition(&apis.Condition{Type: apis.ConditionSucceeded, Status: corev1.ConditionUnknown, Reason: tc.reason, Message: tc.message})
			}
			status := observe(newRun(nil), tr)
			if status.Phase != tc.wantPhase || status.Message != tc.wantMessage {
				t.Errorf("%s (%s), want %s (%s)", status.Phase, status.Message, tc.wantPhase, tc.wantMessage)
			}
			if !equality.Semantic.DeepEqual(status.Steps, tc.wantSteps) {
				t.Errorf("steps = %v, want %v", status.Steps, tc.wantSteps)
			}
		})
	}
}

// Tekton ends the steps of a pod that never started too, and dates their start
// to the TaskRun's creation.
func TestRunCancelledWhilePendingHasNoSteps(t *testing.T) {
	tr := &tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: at(0, 0)}}
	lease := endedStep("lease", at(20, 0), 1)
	lease.Terminated.StartedAt = at(0, 0)
	tr.Status.Steps = []tektonv1.StepState{lease}
	done(tr, corev1.ConditionFalse, "cancelled", nil)
	if status := observe(newRun(nil), tr); len(status.Steps) != 0 {
		t.Errorf("steps = %v", status.Steps)
	}
}

func TestPlanRun(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		change                  func(*api.TestRun)
		wantLease, wantSelector string
		wantFlashCmd, wantPower string
		wantErr                 string
	}{
		{name: "target mapping", wantLease: testID, wantSelector: "board=ride4", wantFlashCmd: "flash it", wantPower: "dutlink.power"},
		{name: "overrides", change: func(run *api.TestRun) {
			run.Spec.Jumpstarter.ExporterSelector, run.Spec.Jumpstarter.FlashCmd = "name=mine", "flash mine"
		}, wantLease: testID, wantSelector: "name=mine", wantFlashCmd: "flash mine", wantPower: "dutlink.power"},
		{name: "unknown target", change: func(run *api.TestRun) { run.Spec.Target = "rpi" }, wantErr: `no selector for target "rpi"`},
		{name: "unknown target on a leased board", change: func(run *api.TestRun) {
			run.Spec.Target, run.Spec.Jumpstarter.LeaseName = "rpi", "mine"
		}, wantLease: "mine", wantPower: "power"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := planRun(newRun(tc.change), newConfig())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one with %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if plan.LeaseID != tc.wantLease || plan.Selector != tc.wantSelector || plan.FlashCmd != tc.wantFlashCmd || plan.Boot.PowerDriver != tc.wantPower {
				t.Errorf("plan = lease %q, selector %q, flash %q, power %q", plan.LeaseID, plan.Selector, plan.FlashCmd, plan.Boot.PowerDriver)
			}
			if plan.BoardWait != 30*time.Minute || plan.Boot.ReadyPattern != "login:" || plan.RunnerImage != api.DefaultJumpstarterImage || plan.LeaseTags != "platform=caib,build-name=smoke" {
				t.Errorf("defaults = %+v", plan)
			}
		})
	}
}

// world is a cluster with one TestRun in it.
type world struct {
	t      *testing.T
	client client.Client
	r      *Reconciler
	events chan string
}

func newWorld(t *testing.T, objects ...client.Object) world {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(api.AddToScheme(scheme))
	utilruntime.Must(tektonv1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&api.TestRun{}, &tektonv1.TaskRun{}).Build()
	recorder := events.NewFakeRecorder(100)
	return world{t: t, client: c, r: &Reconciler{Client: c, APIReader: c, Scheme: scheme, Recorder: recorder}, events: recorder.Events}
}

func (w world) reconcile() api.TestRunStatus {
	w.t.Helper()
	key := client.ObjectKey{Name: "smoke", Namespace: "ns"}
	if _, err := w.r.Reconcile(w.t.Context(), ctrl.Request{NamespacedName: key}); err != nil {
		w.t.Fatal(err)
	}
	run := &api.TestRun{}
	if err := w.client.Get(w.t.Context(), key, run); err != nil {
		w.t.Fatal(err)
	}
	return run.Status
}

// taskRun returns a TaskRun, or nil when there is none.
func (w world) taskRun(name string) *tektonv1.TaskRun {
	w.t.Helper()
	tr := &tektonv1.TaskRun{}
	if err := w.client.Get(w.t.Context(), client.ObjectKey{Name: name, Namespace: "ns"}, tr); err != nil {
		if client.IgnoreNotFound(err) != nil {
			w.t.Fatal(err)
		}
		return nil
	}
	return tr
}

func (w world) end(name string, status corev1.ConditionStatus, results map[string]string) {
	w.t.Helper()
	tr := w.taskRun(name)
	if tr == nil {
		w.t.Fatalf("there is no TaskRun %s", name)
	}
	done(tr, status, "message", results)
	if err := w.client.Status().Update(w.t.Context(), tr); err != nil {
		w.t.Fatal(err)
	}
}

// expectEvents checks the events since the last call, by the start of each.
func (w world) expectEvents(want ...string) {
	w.t.Helper()
	var got []string
	for len(w.events) > 0 {
		got = append(got, <-w.events)
	}
	if !slices.EqualFunc(got, want, strings.HasPrefix) {
		w.t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (w world) expect(status api.TestRunStatus, phase api.TestRunPhase, lease api.TestRunLeaseState) {
	w.t.Helper()
	var got api.TestRunLeaseState
	if status.Lease != nil {
		got = status.Lease.State
	}
	if status.Phase != phase || got != lease {
		w.t.Fatalf("phase %s (%s), lease %q, want %s, %q", status.Phase, status.Message, got, phase, lease)
	}
}

func TestReconcilePassingRun(t *testing.T) {
	w := newWorld(t, newRun(nil), newConfig())
	w.expect(w.reconcile(), api.TestRunPending, api.TestRunLeaseHeld)
	tr := w.taskRun(testID)
	if tr == nil || !metav1.IsControlledBy(tr, newRun(nil)) || tr.Spec.ServiceAccountName != api.BuildServiceAccountName {
		t.Fatalf("TaskRun = %+v", tr)
	}

	w.end(testID, corev1.ConditionTrue, map[string]string{
		tasks.TestRunResultExporter: "board-1", tasks.TestRunResultBootMillis: "41200", tasks.TestRunResultSuiteCommit: "abc",
	})
	status := w.reconcile()
	w.expect(status, api.TestRunPassed, api.TestRunLeaseHeld)
	if status.Exporter != "board-1" || status.SuiteCommit != "abc" || status.Measurements == nil || *status.Measurements.BootMillis != 41200 || status.CompletionTime == nil {
		t.Errorf("status = %+v", status)
	}

	w.expect(w.reconcile(), api.TestRunPassed, api.TestRunLeaseReleasing)
	w.end(testID+"-release", corev1.ConditionTrue, nil)
	w.expect(w.reconcile(), api.TestRunPassed, api.TestRunLeaseReleased)
	w.reconcile()
	w.expectEvents("Normal Pending ", "Normal Passed ", "Normal LeaseReleased ")
}

// Each phase is reported once, however often the run is reconciled, and so is
// its verdict.
func TestReconcileReportsProgress(t *testing.T) {
	resetMetrics()
	w := newWorld(t, newRun(nil), newConfig())
	reach := func(states ...tektonv1.StepState) {
		t.Helper()
		tr := w.taskRun(testID)
		tr.Status.Steps = states
		if err := w.client.Status().Update(t.Context(), tr); err != nil {
			t.Fatal(err)
		}
		w.reconcile()
		w.reconcile()
	}
	w.reconcile()
	reach(runningStep("lease"), runningStep("flash"), runningStep("boot"))
	reach(endedStep("lease", at(3, 0), 0), runningStep("flash"), runningStep("boot"))
	reach(endedStep("lease", at(3, 0), 0), endedStep("flash", at(9, 0), 0), runningStep("boot"))
	w.expectEvents("Normal Pending ", "Normal WaitingForBoard ", "Normal Flashing ", "Normal Booting ")
	if got := metricValue(t, testRunTotal.WithLabelValues("ride4", "failed")); got != 0 {
		t.Errorf("%v failed runs before the verdict", got)
	}

	tr := w.taskRun(testID)
	tr.Status.Steps = []tektonv1.StepState{endedStep("lease", at(3, 0), 0), endedStep("flash", at(9, 0), 0), endedStep("boot", at(10, 0), 1)}
	if err := w.client.Status().Update(t.Context(), tr); err != nil {
		t.Fatal(err)
	}
	w.end(testID, corev1.ConditionFalse, map[string]string{tasks.TestRunResultExporter: "board-1", tasks.TestRunResultBootMillis: "41200", tasks.TestRunResultFailure: "no boot at 100%s"})
	w.reconcile()
	w.reconcile()
	w.expectEvents("Warning Failed Phase is now Failed: no boot at 100%s")
	for name, tc := range map[string]struct {
		metric prometheus.Metric
		want   float64
	}{
		"failed runs":        {testRunTotal.WithLabelValues("ride4", "failed"), 1},
		"passed runs":        {testRunTotal.WithLabelValues("ride4", "passed"), 0},
		"seconds to boot":    {testRunBootSeconds.WithLabelValues("ride4").(prometheus.Metric), 41.2},
		"seconds of waiting": {testRunBoardWaitSeconds.WithLabelValues("ride4").(prometheus.Metric), 120},
	} {
		if got := metricValue(t, tc.metric); got != tc.want {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
}

// A run that gave up waiting did not measure how long a board takes.
func TestReconcileCountsOnlyWaitsForABoard(t *testing.T) {
	resetMetrics()
	w := newWorld(t, newRun(nil), newConfig())
	w.reconcile()
	tr := w.taskRun(testID)
	tr.Status.Steps = []tektonv1.StepState{endedStep("lease", at(31, 0), 1)}
	if err := w.client.Status().Update(t.Context(), tr); err != nil {
		t.Fatal(err)
	}
	w.end(testID, corev1.ConditionFalse, map[string]string{tasks.TestRunResultError: "no board was free"})
	if steps := w.reconcile().Steps; len(steps) != 1 {
		t.Errorf("steps = %v", steps)
	}
	if got := metricValue(t, testRunBoardWaitSeconds.WithLabelValues("ride4").(prometheus.Metric)); got != 0 {
		t.Errorf("waited %v seconds for a board that never came", got)
	}
	if got := metricValue(t, testRunTotal.WithLabelValues("ride4", "error")); got != 1 {
		t.Errorf("%v runs ended in an error, want 1", got)
	}
}

func resetMetrics() {
	testRunTotal.Reset()
	testRunBootSeconds.Reset()
	testRunBoardWaitSeconds.Reset()
}

// metricValue returns a counter's value or a histogram's sum.
func metricValue(t *testing.T, metric prometheus.Metric) float64 {
	t.Helper()
	data := &dto.Metric{}
	if err := metric.Write(data); err != nil {
		t.Fatal(err)
	}
	if data.Histogram != nil {
		return data.Histogram.GetSampleSum()
	}
	return data.Counter.GetValue()
}

// The API server refuses an event with a note of more than 1024 bytes.
func TestReconcileBoundsEventNotes(t *testing.T) {
	w := newWorld(t, newRun(nil), newConfig())
	w.reconcile()
	w.end(testID, corev1.ConditionFalse, map[string]string{tasks.TestRunResultFailure: strings.Repeat("ü", 900)})
	w.reconcile()
	<-w.events
	note := strings.TrimPrefix(<-w.events, "Warning Failed ")
	if len(note) > 1024 || len(note) < 1000 || !utf8.ValidString(note) {
		t.Errorf("a note of %d bytes, valid UTF-8: %v", len(note), utf8.ValidString(note))
	}
}

func TestReconcileKeepsBoard(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*api.TestRun)
		lease  api.TestRunLeaseState
	}{
		"of a failed image": {lease: api.TestRunLeaseHeld},
		"of a named lease": {change: func(run *api.TestRun) {
			run.Spec.Jumpstarter.LeaseName, run.Spec.ReleaseLease = "mine", api.ReleaseLeaseAlways
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, newRun(tc.change), newConfig())
			w.reconcile()
			w.end(testID, corev1.ConditionFalse, map[string]string{tasks.TestRunResultExporter: "board-1", tasks.TestRunResultFailure: "no boot"})
			w.reconcile()
			w.expect(w.reconcile(), api.TestRunFailed, tc.lease)
			if w.taskRun(testID+"-release") != nil {
				t.Error("the lease was released")
			}
		})
	}
}

func TestReconcileDoesNotStart(t *testing.T) {
	gateOff := newConfig()
	gateOff.Spec.FeatureGates = nil
	for name, tc := range map[string]struct {
		change      func(*api.TestRun)
		config      []client.Object
		wantPhase   api.TestRunPhase
		wantMessage string
	}{
		"gate off":          {config: []client.Object{gateOff}, wantPhase: api.TestRunError, wantMessage: "feature gate is off"},
		"no OperatorConfig": {wantPhase: api.TestRunError, wantMessage: "feature gate is off"},
		"unknown target": {change: func(run *api.TestRun) { run.Spec.Target = "rpi" }, config: []client.Object{newConfig()},
			wantPhase: api.TestRunError, wantMessage: "no selector"},
		"cancelled": {change: cancel, config: []client.Object{newConfig()}, wantPhase: api.TestRunCancelled, wantMessage: "before it started"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, append(tc.config, newRun(tc.change))...)
			w.reconcile()
			status := w.reconcile()
			w.expect(status, tc.wantPhase, "")
			if !strings.Contains(status.Message, tc.wantMessage) || status.CompletionTime == nil {
				t.Errorf("status = %+v, want message %q", status, tc.wantMessage)
			}
			if w.taskRun(testID) != nil || w.taskRun(testID+"-release") != nil {
				t.Error("a TaskRun was created")
			}
		})
	}
}

func cancel(run *api.TestRun) {
	run.Annotations = map[string]string{terminal.CancellationAnnotation: "true"}
}

func TestReconcileCancelsStartedRun(t *testing.T) {
	w := newWorld(t, newRun(nil), newConfig())
	w.reconcile()
	run := &api.TestRun{}
	if err := w.client.Get(t.Context(), client.ObjectKey{Name: "smoke", Namespace: "ns"}, run); err != nil {
		t.Fatal(err)
	}
	cancel(run)
	run.Spec.ReleaseLease = api.ReleaseLeaseNever
	if err := w.client.Update(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	w.expect(w.reconcile(), api.TestRunPending, api.TestRunLeaseHeld)
	if !w.taskRun(testID).IsCancelled() {
		t.Fatal("the TaskRun was not cancelled")
	}
	w.end(testID, corev1.ConditionFalse, nil)
	w.expect(w.reconcile(), api.TestRunCancelled, api.TestRunLeaseHeld)
	w.expect(w.reconcile(), api.TestRunCancelled, api.TestRunLeaseReleasing)
	w.expectEvents("Normal Pending ", "Normal Cancelled ")
	w.end(testID+"-release", corev1.ConditionFalse, map[string]string{tasks.TestRunResultError: "token expired"})
	status := w.reconcile()
	w.expect(status, api.TestRunCancelled, api.TestRunLeaseReleaseFailed)
	if status.Lease.Message != "token expired" {
		t.Errorf("lease = %+v", status.Lease)
	}
	w.expect(w.reconcile(), api.TestRunCancelled, api.TestRunLeaseReleaseFailed)
	w.expectEvents("Warning LeaseReleaseFailed ")
}

// A release that was killed leaves no result, only what Tekton says about it.
func TestReconcileExplainsKilledRelease(t *testing.T) {
	w := newWorld(t, newRun(nil), newConfig())
	w.reconcile()
	w.end(testID, corev1.ConditionTrue, map[string]string{tasks.TestRunResultExporter: "board-1"})
	w.reconcile()
	w.reconcile()
	w.end(testID+"-release", corev1.ConditionFalse, nil)
	if lease := w.reconcile().Lease; lease.State != api.TestRunLeaseReleaseFailed || lease.Message != "message" {
		t.Errorf("lease = %+v", lease)
	}
}

// The run's TaskRun can exist without the run's status saying so, when writing
// the status failed. The run then goes on, whatever changed in between.
func TestReconcileRecoversLostStatus(t *testing.T) {
	config := newConfig()
	w := newWorld(t, newRun(nil), config)
	w.reconcile()
	run := &api.TestRun{}
	if err := w.client.Get(t.Context(), client.ObjectKey{Name: "smoke", Namespace: "ns"}, run); err != nil {
		t.Fatal(err)
	}
	run.Status = api.TestRunStatus{}
	if err := w.client.Status().Update(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if err := w.client.Delete(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	status := w.reconcile()
	w.expect(status, api.TestRunPending, api.TestRunLeaseHeld)
	if status.TaskRunName != testID {
		t.Errorf("taskRunName = %q", status.TaskRunName)
	}
}

// The lease is released even when the TaskRun and the target's mapping are gone.
func TestReconcileReleasesAfterLoss(t *testing.T) {
	config := newConfig()
	w := newWorld(t, newRun(nil), config)
	w.reconcile()
	if err := w.client.Delete(t.Context(), w.taskRun(testID)); err != nil {
		t.Fatal(err)
	}
	if err := w.client.Delete(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	status := w.reconcile()
	w.expect(status, api.TestRunError, api.TestRunLeaseHeld)
	if !strings.Contains(status.Message, "TaskRun was deleted") {
		t.Errorf("message = %q", status.Message)
	}
	w.expect(w.reconcile(), api.TestRunError, api.TestRunLeaseReleasing)
}
