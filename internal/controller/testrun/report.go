package testrun

import (
	"fmt"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
)

// maxEventNote is the most bytes that the API server takes in an event's note.
const maxEventNote = 1024

var (
	testRunTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "ado", Subsystem: "testrun", Name: "total",
		Help: "Finished TestRuns observed by this operator process, by result: passed, failed, error or cancelled",
	}, []string{"target", "result"})

	testRunBootSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "ado", Subsystem: "testrun", Name: "boot_seconds",
		Help:    "Time from power-on to the target's ready pattern in seconds, for images that booted",
		Buckets: []float64{10, 20, 30, 45, 60, 90, 120, 180, 300, 600},
	}, []string{"target"})

	testRunBoardWaitSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "ado", Subsystem: "testrun", Name: "board_wait_seconds",
		Help:    "Time TestRuns waited for a board in seconds, for runs that got one",
		Buckets: []float64{10, 30, 60, 120, 300, 600, 900, 1200, 1800, 3600},
	}, []string{"target"})
)

func init() {
	metrics.Registry.MustRegister(testRunTotal, testRunBootSeconds, testRunBoardWaitSeconds)
}

// reportPhase tells events, and metrics once the run has finished, that the run
// has entered its phase.
func (r *Reconciler) reportPhase(run *automotivev1alpha1.TestRun) {
	phase, note := run.Status.Phase, fmt.Sprintf("Phase is now %s", run.Status.Phase)
	if run.Status.Message != "" {
		note += ": " + run.Status.Message
	}
	eventType := corev1.EventTypeNormal
	if phase == automotivev1alpha1.TestRunFailed || phase == automotivev1alpha1.TestRunError {
		eventType = corev1.EventTypeWarning
	}
	r.event(run, eventType, string(phase), note)
	recordPhase(run)
}

func recordPhase(run *automotivev1alpha1.TestRun) {
	target := run.Spec.Target
	if !run.Status.Phase.Finished() {
		// Counters that start at zero, so that increase() sees the first verdict.
		for _, phase := range []automotivev1alpha1.TestRunPhase{
			automotivev1alpha1.TestRunPassed, automotivev1alpha1.TestRunFailed, automotivev1alpha1.TestRunError, automotivev1alpha1.TestRunCancelled,
		} {
			testRunTotal.WithLabelValues(target, strings.ToLower(string(phase)))
		}
		return
	}
	testRunTotal.WithLabelValues(target, strings.ToLower(string(run.Status.Phase))).Inc()
	if measured := run.Status.Measurements; measured != nil && measured.BootMillis != nil {
		testRunBootSeconds.WithLabelValues(target).Observe(float64(*measured.BootMillis) / 1000)
	}
	for _, step := range run.Status.Steps {
		if step.Name == tasks.TestRunStepLease && run.Status.Exporter != "" {
			testRunBoardWaitSeconds.WithLabelValues(target).Observe(step.CompletionTime.Sub(step.StartTime.Time).Seconds())
		}
	}
}

// reportLease tells events how a release ended.
func (r *Reconciler) reportLease(run *automotivev1alpha1.TestRun) {
	switch lease := run.Status.Lease; lease.State {
	case automotivev1alpha1.TestRunLeaseReleased:
		r.event(run, corev1.EventTypeNormal, "LeaseReleased", fmt.Sprintf("Lease %s was released", lease.ID))
	case automotivev1alpha1.TestRunLeaseReleaseFailed:
		r.event(run, corev1.EventTypeWarning, "LeaseReleaseFailed", fmt.Sprintf("Lease %s holds its board until it expires: %s", lease.ID, lease.Message))
	case automotivev1alpha1.TestRunLeaseHeld, automotivev1alpha1.TestRunLeaseReleasing:
	}
}

func (r *Reconciler) event(run *automotivev1alpha1.TestRun, eventType, reason, note string) {
	if len(note) > maxEventNote {
		note = strings.ToValidUTF8(note[:maxEventNote], "")
	}
	r.Recorder.Eventf(run, nil, eventType, reason, reason, "%s", note)
}
