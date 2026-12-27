// Package testrun provides the controller for TestRun resources.
package testrun

import (
	"context"
	"fmt"

	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/featuregates"
)

// Reconciler runs each TestRun as one TaskRun, and releases the lease that one
// created with a second. The second works whatever ended the first.
type Reconciler struct {
	client.Client
	// APIReader reads without the manager's cache, which may not have a TaskRun
	// created moments ago.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Recorder  events.EventRecorder
}

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=testruns,verbs=get;list;watch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=testruns/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=testruns/finalizers,verbs=update
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=tekton.dev,namespace=system,resources=taskruns,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=events.k8s.io,namespace=system,resources=events,verbs=create;patch

// Reconcile moves a TestRun towards its verdict, then releases its lease.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	run := &automotivev1alpha1.TestRun{}
	if err := r.Get(ctx, req.NamespacedName, run); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !run.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	if run.Status.Phase.Finished() {
		return ctrl.Result{}, r.releaseLease(ctx, run)
	}
	tr, err := r.taskRun(ctx, run, runID(run))
	switch {
	case err != nil:
		return ctrl.Result{}, err
	case tr != nil:
		return ctrl.Result{}, r.follow(ctx, run, tr)
	case run.Status.TaskRunName != "":
		return ctrl.Result{}, r.finish(ctx, run, automotivev1alpha1.TestRunError, "the run's TaskRun was deleted")
	default:
		return ctrl.Result{}, r.start(ctx, run)
	}
}

// start creates the run's TaskRun. The feature gate matters only here: runs that
// have started finish.
func (r *Reconciler) start(ctx context.Context, run *automotivev1alpha1.TestRun) error {
	if cancelRequested(run) {
		return r.finish(ctx, run, automotivev1alpha1.TestRunCancelled, "the run was cancelled before it started")
	}
	config, err := r.operatorConfig(ctx)
	if err != nil {
		return err
	}
	if !featuregates.NewFromConfig(&config.Spec).Enabled(featuregates.TestRuns) {
		return r.finish(ctx, run, automotivev1alpha1.TestRunError, "the OperatorConfig's TestRuns feature gate is off")
	}
	plan, err := planRun(run, config)
	if err != nil {
		return r.finish(ctx, run, automotivev1alpha1.TestRunError, err.Error())
	}
	tr, err := r.createTaskRun(ctx, run, runID(run), tasks.GenerateTestRunTaskRunSpec(plan, buildConfig(config)))
	if err != nil {
		return err
	}
	return r.follow(ctx, run, tr)
}

// follow records how far the run's TaskRun is, and stops it on request.
func (r *Reconciler) follow(ctx context.Context, run *automotivev1alpha1.TestRun, tr *tektonv1.TaskRun) error {
	if cancelRequested(run) && !tr.IsDone() && !tr.IsCancelled() {
		before := tr.DeepCopy()
		tr.Spec.Status = tektonv1.TaskRunSpecStatusCancelled
		if err := r.Patch(ctx, tr, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("cancel TaskRun %s: %w", tr.Name, err)
		}
	}
	status := observe(run, tr)
	if equality.Semantic.DeepEqual(status, run.Status) {
		return nil
	}
	return r.save(ctx, run, status)
}

// finish ends a run that has no TaskRun to observe.
func (r *Reconciler) finish(ctx context.Context, run *automotivev1alpha1.TestRun, phase automotivev1alpha1.TestRunPhase, message string) error {
	now := metav1.Now()
	status := *run.Status.DeepCopy()
	status.Phase = phase
	status.Message = terminal.Bound(message, 1024)
	status.CompletionTime = &now
	return r.save(ctx, run, status)
}

// save writes the run's status, and then tells events and metrics about a new
// phase or the end of a release. Whoever fails to write a status does not
// report it, so each change is reported once.
func (r *Reconciler) save(ctx context.Context, run *automotivev1alpha1.TestRun, status automotivev1alpha1.TestRunStatus) error {
	before := run.Status
	run.Status = status
	if err := r.Status().Update(ctx, run); err != nil {
		return err
	}
	if status.Phase != before.Phase {
		r.reportPhase(run)
	}
	if status.Lease != nil && before.Lease != nil && status.Lease.State != before.Lease.State {
		r.reportLease(run)
	}
	return nil
}

// releaseLease releases the lease a finished run created, if it should.
func (r *Reconciler) releaseLease(ctx context.Context, run *automotivev1alpha1.TestRun) error {
	if !run.MustReleaseLease() {
		return nil
	}
	lease := *run.Status.Lease
	name := lease.ID + "-release"
	tr, err := r.taskRun(ctx, run, name)
	if err != nil {
		return err
	}
	if tr == nil {
		config, err := r.operatorConfig(ctx)
		if err != nil {
			return err
		}
		// Not planRun's plan: it fails when the target's mapping is gone, and the
		// lease needs to go all the same.
		plan := tasks.TestRunPlan{Spec: run.Spec, LeaseID: lease.ID, RunnerImage: config.Spec.GetTestRunnerImage()}
		if tr, err = r.createTaskRun(ctx, run, name, tasks.GenerateTestRunReleaseSpec(plan)); err != nil {
			return err
		}
	}
	status := *run.Status.DeepCopy()
	*status.Lease = released(lease, tr)
	if *status.Lease == lease {
		return nil
	}
	return r.save(ctx, run, status)
}

func cancelRequested(run *automotivev1alpha1.TestRun) bool {
	return run.Annotations[terminal.CancellationAnnotation] == labels.ValueTrue
}

// operatorConfig returns the operator's settings, all defaults without an OperatorConfig.
func (r *Reconciler) operatorConfig(ctx context.Context) (*automotivev1alpha1.OperatorConfig, error) {
	config := &automotivev1alpha1.OperatorConfig{}
	key := client.ObjectKey{Name: "config", Namespace: controllerutils.OperatorNamespace()}
	if err := r.Get(ctx, key, config); client.IgnoreNotFound(err) != nil {
		return nil, fmt.Errorf("read OperatorConfig: %w", err)
	}
	return config, nil
}

// taskRun returns one of the run's TaskRuns, or nil when there is none.
func (r *Reconciler) taskRun(ctx context.Context, run *automotivev1alpha1.TestRun, name string) (*tektonv1.TaskRun, error) {
	tr := &tektonv1.TaskRun{}
	key := client.ObjectKey{Name: name, Namespace: run.Namespace}
	err := r.Get(ctx, key, tr)
	if k8serrors.IsNotFound(err) {
		err = r.APIReader.Get(ctx, key, tr)
	}
	if k8serrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read TaskRun %s: %w", name, err)
	}
	return tr, nil
}

func (r *Reconciler) createTaskRun(ctx context.Context, run *automotivev1alpha1.TestRun, name string, spec tektonv1.TaskRunSpec) (*tektonv1.TaskRun, error) {
	tr := &tektonv1.TaskRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: run.Namespace,
			Labels: map[string]string{
				labels.ManagedBy: labels.ValueOperator,
				labels.TestRun:   controllerutils.SanitizeLabelValue(run.Name),
			},
		},
		Spec: spec,
	}
	if err := controllerutil.SetControllerReference(run, tr, r.Scheme); err != nil {
		return nil, err
	}
	if err := r.Create(ctx, tr); err != nil {
		return nil, fmt.Errorf("create TaskRun %s: %w", name, err)
	}
	return tr, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	builder := ctrl.NewControllerManagedBy(mgr).For(&automotivev1alpha1.TestRun{})
	// A watch on an absent CRD would keep the whole manager from starting. The
	// operator restarts once Tekton is there.
	installed, err := controllerutils.TektonInstalled(mgr.GetRESTMapper(), "TaskRun")
	if err != nil {
		return err
	}
	if installed {
		builder = builder.Owns(&tektonv1.TaskRun{})
	} else if err := controllerutils.WatchForTekton(mgr); err != nil {
		return err
	}
	return builder.Complete(r)
}
