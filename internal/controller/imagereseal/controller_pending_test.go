package imagereseal

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	"github.com/go-logr/logr"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	"golang.org/x/net/http2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// pendingJobName is the name every pending-path test uses; each test builds its
// own client, so one name per test is enough.
const pendingJobName = "job-1"

// pendingResealJob builds an un-started job. Its architecture is set so the
// controller never tries to inspect the source image over the network.
func pendingResealJob(stages ...string) *automotivev1alpha1.ImageReseal {
	spec := automotivev1alpha1.ImageResealSpec{
		InputRef:     "quay.io/test/bootc:seal",
		OutputRef:    "quay.io/test/bootc:resealed",
		BuilderImage: "quay.io/test/builder:latest",
		Architecture: "amd64",
	}
	if len(stages) == 1 {
		spec.Operation = stages[0]
	} else {
		spec.Stages = stages
	}
	return &automotivev1alpha1.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{Name: pendingJobName, Namespace: "ns", UID: types.UID(pendingJobName)},
		Spec:       spec,
	}
}

func pendingTestReconciler(t *testing.T, objs []client.Object, funcs interceptor.Funcs) (client.Client, *Reconciler) {
	t.Helper()
	scheme := newTestScheme()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&automotivev1alpha1.ImageReseal{}).
		WithObjects(objs...).
		WithInterceptorFuncs(funcs).
		Build()
	return c, &Reconciler{Client: c, Scheme: scheme, Log: logr.Discard()}
}

func reconcilePending(t *testing.T, r *Reconciler) error {
	t.Helper()
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: pendingJobName}})
	return err
}

func getPendingJob(t *testing.T, c client.Client) *automotivev1alpha1.ImageReseal {
	t.Helper()
	job := &automotivev1alpha1.ImageReseal{}
	if err := c.Get(t.Context(), types.NamespacedName{Namespace: "ns", Name: pendingJobName}, job); err != nil {
		t.Fatal(err)
	}
	return job
}

func assertJobNotFailed(t *testing.T, c client.Client) {
	t.Helper()
	if job := getPendingJob(t, c); job.Status.Phase == phaseFailed {
		t.Fatalf("phase = Failed (%q); a transient error must leave the job retryable", job.Status.Message)
	}
}

// A transient API error reading the OperatorConfig must be returned so the
// reconcile retries, not turned into a final Failed phase.
func TestPendingRetriesOperatorConfigReadError(t *testing.T) {
	job := pendingResealJob("reseal")
	apiErr := apierrors.NewServiceUnavailable("apiserver unavailable")
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*automotivev1alpha1.OperatorConfig); ok {
				return apiErr
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	err := reconcilePending(t, r)
	if !stderrors.Is(err, apiErr) {
		t.Fatalf("Reconcile error = %v, want the transient OperatorConfig error returned", err)
	}
	assertJobNotFailed(t, c)
	// The backoff can grow long, so the job says what is being retried.
	got := getPendingJob(t, c)
	if got.Status.Phase != phasePending {
		t.Errorf("phase = %q, want Pending while the read is retried", got.Status.Phase)
	}
	if !strings.Contains(got.Status.Message, "retrying") {
		t.Errorf("message = %q, want the retry shown", got.Status.Message)
	}
}

// A conflict updating the sealed Tasks is transient: the reconcile must retry
// instead of failing the job.
func TestPendingRetriesSealedTaskUpdateConflict(t *testing.T) {
	job := pendingResealJob("reseal")
	existing := tasks.GenerateSealedTaskForOperation("ns", tasks.SealedOperationNames[0])
	conflict := apierrors.NewConflict(
		schema.GroupResource{Group: "tekton.dev", Resource: "tasks"}, existing.Name, stderrors.New("the object has been modified"))

	c, r := pendingTestReconciler(t, []client.Object{job, existing}, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*tektonv1.Task); ok {
				return conflict
			}
			return c.Update(ctx, obj, opts...)
		},
	})

	err := reconcilePending(t, r)
	if !stderrors.Is(err, conflict) {
		t.Fatalf("Reconcile error = %v, want the update conflict returned", err)
	}
	assertJobNotFailed(t, c)
}

// A transient error creating the TaskRun or PipelineRun must be retried too.
// A response cut short counts: the server may have created the run, and the next
// reconcile finds and reuses it.
func TestPendingRetriesRunCreateError(t *testing.T) {
	tests := []struct {
		name   string
		stages []string
		create func(client.Object) bool
		err    error
	}{
		{
			name:   "taskrun unavailable",
			stages: []string{"reseal"},
			create: func(obj client.Object) bool { _, ok := obj.(*tektonv1.TaskRun); return ok },
			err:    apierrors.NewServiceUnavailable("apiserver unavailable"),
		},
		{
			name:   "pipelinerun unavailable",
			stages: []string{"prepare-reseal", "reseal"},
			create: func(obj client.Object) bool { _, ok := obj.(*tektonv1.PipelineRun); return ok },
			err:    apierrors.NewServiceUnavailable("apiserver unavailable"),
		},
		{
			name:   "taskrun response truncated",
			stages: []string{"reseal"},
			create: func(obj client.Object) bool { _, ok := obj.(*tektonv1.TaskRun); return ok },
			err:    io.ErrUnexpectedEOF,
		},
		{
			name:   "pipelinerun response truncated",
			stages: []string{"prepare-reseal", "reseal"},
			create: func(obj client.Object) bool { _, ok := obj.(*tektonv1.PipelineRun); return ok },
			err:    io.ErrUnexpectedEOF,
		},
		{
			name:   "taskrun stream reset",
			stages: []string{"reseal"},
			create: func(obj client.Object) bool { _, ok := obj.(*tektonv1.TaskRun); return ok },
			err:    http2.StreamError{StreamID: 1, Code: http2.ErrCodeInternal},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job := pendingResealJob(tc.stages...)
			c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if tc.create(obj) {
						return tc.err
					}
					return c.Create(ctx, obj, opts...)
				},
			})

			err := reconcilePending(t, r)
			if !stderrors.Is(err, tc.err) {
				t.Fatalf("Reconcile error = %v, want the transient create error returned", err)
			}
			assertJobNotFailed(t, c)
		})
	}
}

// Validation problems a retry cannot fix still fail the job.
func TestPendingFailsJobForInvalidSpec(t *testing.T) {
	tests := []struct {
		name   string
		stages []string
	}{
		{name: "no stages"},
		{name: "unknown stage", stages: []string{"bogus-op"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, r := pendingTestReconciler(t, []client.Object{pendingResealJob(tc.stages...)}, interceptor.Funcs{})

			if err := reconcilePending(t, r); err != nil {
				t.Fatalf("Reconcile returned error: %v", err)
			}

			job := getPendingJob(t, c)
			if job.Status.Phase != phaseFailed {
				t.Fatalf("phase = %q, want Failed for an invalid spec", job.Status.Phase)
			}
		})
	}
}

// The OperatorConfig is read once per reconcile. A missing config is accepted
// (defaults are used) rather than failing the job.
func TestPendingReadsOperatorConfigOnce(t *testing.T) {
	tests := []struct {
		name   string
		config bool
	}{
		{name: "missing config"},
		{name: "present config", config: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			objs := []client.Object{pendingResealJob("reseal")}
			if tc.config {
				objs = append(objs, &automotivev1alpha1.OperatorConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: controllerutils.OperatorNamespace()},
				})
			}

			gets := 0
			c, r := pendingTestReconciler(t, objs, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*automotivev1alpha1.OperatorConfig); ok {
						gets++
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})

			if err := reconcilePending(t, r); err != nil {
				t.Fatalf("Reconcile returned error: %v", err)
			}
			if gets != 1 {
				t.Fatalf("OperatorConfig read %d times, want 1", gets)
			}

			job := getPendingJob(t, c)
			if job.Status.Phase != phaseRunning {
				t.Fatalf("phase = %q (%q), want Running", job.Status.Phase, job.Status.Message)
			}
		})
	}
}

// The values derived from the OperatorConfig reach task generation and the run
// params, and a nil config degrades to defaults.
func TestOperatorConfigValuesPropagate(t *testing.T) {
	if got := insecureRegistryValue(nil); got != "false" {
		t.Fatalf("insecureRegistryValue(nil) = %q, want false", got)
	}
	if bc := buildConfigFromOperatorConfig(nil); bc == nil || bc.AutomotiveImageBuilderImage != "" {
		t.Fatalf("buildConfigFromOperatorConfig(nil) = %+v, want an empty config", bc)
	}

	config := &automotivev1alpha1.OperatorConfig{
		Spec: automotivev1alpha1.OperatorConfigSpec{
			Images:   &automotivev1alpha1.ImagesConfig{AutomotiveImageBuilder: "quay.io/test/aib:pinned"},
			OSBuilds: &automotivev1alpha1.OSBuildsConfig{InsecureRegistry: true},
		},
	}
	if got := insecureRegistryValue(config); got != "true" {
		t.Fatalf("insecureRegistryValue() = %q, want true", got)
	}
	if got := buildConfigFromOperatorConfig(config).AutomotiveImageBuilderImage; got != "quay.io/test/aib:pinned" {
		t.Fatalf("AutomotiveImageBuilderImage = %q, want the configured image", got)
	}
}

// While Tekton is not installed the job must not fail: it shows why it is
// waiting and looks again after a fixed interval.
func TestPendingWaitsVisiblyWithoutTekton(t *testing.T) {
	job := pendingResealJob("reseal")
	noMatch := &apimeta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "tekton.dev", Kind: "Task"}}
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*tektonv1.Task); ok {
				return noMatch
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: pendingJobName}})
	if err != nil {
		t.Fatalf("Reconcile error = %v, want a visible wait while Tekton is missing", err)
	}
	if result.RequeueAfter != setupWaitInterval {
		t.Fatalf("RequeueAfter = %v, want the fixed setup wait", result.RequeueAfter)
	}
	got := getPendingJob(t, c)
	if got.Status.Phase == phaseFailed {
		t.Fatalf("phase = Failed (%q); a missing Tekton install must not fail the job", got.Status.Message)
	}
	if !strings.Contains(got.Status.Message, "Tekton") {
		t.Errorf("message = %q, want the missing Tekton install shown", got.Status.Message)
	}
}

// A setup failure a retry cannot fix fails the job, with the reason visible,
// instead of retrying forever.
func TestPendingFailsJobForPermanentSetupError(t *testing.T) {
	job := pendingResealJob("reseal")
	forbidden := apierrors.NewForbidden(
		schema.GroupResource{Group: "tekton.dev", Resource: "tasks"}, "sealed-task", stderrors.New("denied"))
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tektonv1.Task); ok {
				return forbidden
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	if err := reconcilePending(t, r); err != nil {
		t.Fatalf("Reconcile error = %v, want the job failed instead of retried", err)
	}
	got := getPendingJob(t, c)
	if got.Status.Phase != phaseFailed {
		t.Fatalf("phase = %q, want Failed for an error a retry cannot fix", got.Status.Phase)
	}
	if !strings.Contains(got.Status.Message, "denied") {
		t.Errorf("message = %q, want the setup error shown", got.Status.Message)
	}
	if job := got; job.Status.CompletionTime == nil {
		t.Errorf("CompletionTime not set on the failed job")
	}
}

// A run whose create landed before the response was lost must be reused by the
// retry, not written off: the API server already has it.
func TestPendingReusesRunCreatedBeforeResponseLost(t *testing.T) {
	job := pendingResealJob("reseal")
	streamErr := http2.StreamError{StreamID: 1, Code: http2.ErrCodeInternal}
	lost := true
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tektonv1.TaskRun); ok && lost {
				lost = false
				if err := c.Create(ctx, obj, opts...); err != nil {
					return err
				}
				return streamErr
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	if err := reconcilePending(t, r); !stderrors.Is(err, streamErr) {
		t.Fatalf("Reconcile error = %v, want the stream reset returned for a retry", err)
	}
	assertJobNotFailed(t, c)

	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: pendingJobName}}); err != nil {
		t.Fatalf("retry reconcile: %v", err)
	}
	got := getPendingJob(t, c)
	if got.Status.TaskRunName != pendingJobName {
		t.Fatalf("TaskRunName = %q, want the run the first attempt created", got.Status.TaskRunName)
	}
	if got.Status.Phase == phaseFailed {
		t.Fatalf("phase = Failed (%q); the landed run must be reused", got.Status.Message)
	}
}

// Claiming the output ImageStream can fail permanently too: a refusal must fail
// the job, not be retried forever.
func TestPendingFailsJobForPermanentStreamClaimError(t *testing.T) {
	job := pendingResealJob("reseal")
	job.Annotations = map[string]string{labels.RequestedBy: "user"}
	job.Spec.OutputRef = tasks.DefaultInternalRegistryURL + "/ns/resealed:v1"
	forbidden := apierrors.NewForbidden(
		schema.GroupResource{Group: "image.openshift.io", Resource: "imagestreams"}, "resealed", stderrors.New("denied"))
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if obj.GetObjectKind().GroupVersionKind().Kind == "ImageStream" {
				return forbidden
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	if err := reconcilePending(t, r); err != nil {
		t.Fatalf("Reconcile error = %v, want the job failed instead of retried", err)
	}
	got := getPendingJob(t, c)
	if got.Status.Phase != phaseFailed {
		t.Fatalf("phase = %q, want Failed for an error a retry cannot fix", got.Status.Phase)
	}
	if !strings.Contains(got.Status.Message, "denied") {
		t.Errorf("message = %q, want the claim error shown", got.Status.Message)
	}
}

// A same-named run another actor created must not be adopted: the job would
// follow an unrelated run and report its outcome. Only the job's own run — its
// create landed but the response was lost — may be reused.
func TestPendingRejectsForeignRun(t *testing.T) {
	tests := []struct {
		name   string
		stages []string
		run    client.Object
	}{
		{
			name:   "taskrun",
			stages: []string{"reseal"},
			run: &tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{
				Name: pendingJobName, Namespace: "ns",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal",
					Name: "another-job", UID: "another-uid",
				}},
			}},
		},
		{
			name:   "pipelinerun",
			stages: []string{"prepare-reseal", "reseal"},
			run: &tektonv1.PipelineRun{ObjectMeta: metav1.ObjectMeta{
				Name: pendingJobName, Namespace: "ns",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal",
					Name: "another-job", UID: "another-uid",
				}},
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job := pendingResealJob(tc.stages...)
			c, r := pendingTestReconciler(t, []client.Object{job, tc.run}, interceptor.Funcs{})

			if err := reconcilePending(t, r); err != nil {
				t.Fatalf("Reconcile error = %v, want the job failed instead of adopting another job's run", err)
			}
			got := getPendingJob(t, c)
			if got.Status.Phase != phaseFailed {
				t.Fatalf("phase = %q, want Failed for another job's run", got.Status.Phase)
			}
			if got.Status.TaskRunName != "" || got.Status.PipelineRunName != "" {
				t.Errorf("run recorded on the job: taskRun=%q pipelineRun=%q, want none",
					got.Status.TaskRunName, got.Status.PipelineRunName)
			}
			if !strings.Contains(got.Status.Message, "not owned by this job") {
				t.Errorf("message = %q, want the ownership refusal shown", got.Status.Message)
			}
		})
	}
}

// The retry message must not carry the error text: errors such as timeouts vary
// between attempts, and every changed message is a status write whose watch
// event requeues the job at once, skipping the reconcile backoff.
func TestPendingRetryMessageIsStable(t *testing.T) {
	attempt := 0
	statusWrites := 0
	c, r := pendingTestReconciler(t, []client.Object{pendingResealJob("reseal")}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tektonv1.TaskRun); ok {
				attempt++
				return apierrors.NewServiceUnavailable(fmt.Sprintf("attempt-%d detail", attempt))
			}
			return c.Create(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			statusWrites++
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})

	if err := reconcilePending(t, r); err == nil {
		t.Fatal("first reconcile: want the transient error returned")
	}
	first := getPendingJob(t, c)
	if strings.Contains(first.Status.Message, "attempt-") {
		t.Fatalf("message = %q, must not include the varying error text", first.Status.Message)
	}

	writes := statusWrites
	if err := reconcilePending(t, r); err == nil {
		t.Fatal("second reconcile: want the transient error returned")
	}
	if statusWrites != writes {
		t.Errorf("status written again on an unchanged retry (%d writes, want %d)", statusWrites, writes)
	}
	if got := getPendingJob(t, c); got.Status.Message != first.Status.Message {
		t.Errorf("message changed between retries: %q -> %q", first.Status.Message, got.Status.Message)
	}
}

// A transient error that persists past the setup deadline fails the job instead
// of leaving it Pending forever.
func TestPendingFailsAfterSetupDeadline(t *testing.T) {
	job := pendingResealJob("reseal")
	job.CreationTimestamp = metav1.NewTime(time.Now().Add(-2 * setupRetryDeadline))
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tektonv1.TaskRun); ok {
				return apierrors.NewInternalError(stderrors.New("webhook unreachable"))
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	if err := reconcilePending(t, r); err != nil {
		t.Fatalf("Reconcile error = %v, want the job failed after the deadline", err)
	}
	got := getPendingJob(t, c)
	if got.Status.Phase != phaseFailed {
		t.Fatalf("phase = %q, want Failed once the setup deadline has passed", got.Status.Phase)
	}
	if !strings.Contains(got.Status.Message, "webhook unreachable") {
		t.Errorf("message = %q, want the last error shown", got.Status.Message)
	}
}

// A run left by an earlier job of the same name is still being garbage
// collected after a delete and recreate. That clears by itself, so the job
// waits for it instead of failing.
func TestPendingWaitsForPreviousJobsRun(t *testing.T) {
	now := metav1.Now()
	tests := []struct {
		name string
		run  *tektonv1.TaskRun
	}{
		{
			name: "owned by an earlier job of the same name",
			run: &tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{
				Name: pendingJobName, Namespace: "ns",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: automotivev1alpha1.GroupVersion.String(), Kind: "ImageReseal",
					Name: pendingJobName, UID: "earlier-uid",
				}},
			}},
		},
		{
			name: "being deleted",
			run: &tektonv1.TaskRun{ObjectMeta: metav1.ObjectMeta{
				Name: pendingJobName, Namespace: "ns",
				DeletionTimestamp: &now, Finalizers: []string{"test/hold"},
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, r := pendingTestReconciler(t, []client.Object{pendingResealJob("reseal"), tc.run}, interceptor.Funcs{})

			if err := reconcilePending(t, r); err == nil {
				t.Fatal("Reconcile returned nil, want an error so the job retries")
			}
			got := getPendingJob(t, c)
			if got.Status.Phase == phaseFailed {
				t.Fatalf("phase = Failed (%q); a run on its way out must be waited for", got.Status.Message)
			}
			if got.Status.TaskRunName != "" {
				t.Errorf("TaskRunName = %q, the old run must not be adopted", got.Status.TaskRunName)
			}
		})
	}
}

// The ResealRequested event is emitted once, when the run starts, not on every
// failed setup attempt.
func TestPendingAnnouncesOnlyOnceRunStarts(t *testing.T) {
	failCreate := true
	c, r := pendingTestReconciler(t, []client.Object{pendingResealJob("reseal")}, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tektonv1.TaskRun); ok && failCreate {
				return apierrors.NewServiceUnavailable("busy")
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	recorder := events.NewFakeRecorder(20)
	r.Recorder = recorder

	countRequested := func() int {
		n := 0
		for {
			select {
			case e := <-recorder.Events:
				if strings.Contains(e, "ResealRequested") {
					n++
				}
			default:
				return n
			}
		}
	}

	if err := reconcilePending(t, r); err == nil {
		t.Fatal("want the transient error returned")
	}
	if n := countRequested(); n != 0 {
		t.Fatalf("ResealRequested emitted %d times on a failed attempt, want 0", n)
	}

	failCreate = false
	if err := reconcilePending(t, r); err != nil {
		t.Fatalf("retry reconcile: %v", err)
	}
	if n := countRequested(); n != 1 {
		t.Fatalf("ResealRequested emitted %d times once the run started, want 1", n)
	}
	if got := getPendingJob(t, c); got.Status.Phase != phaseRunning {
		t.Fatalf("phase = %q, want Running", got.Status.Phase)
	}
}

// Reading the job's setup Secrets can fail transiently too; that is retried
// like any other setup step, not failed or retried silently.
func TestPendingRetriesSetupSecretReadError(t *testing.T) {
	job := pendingResealJob("reseal")
	job.Annotations = map[string]string{labels.RequestedBy: "user"}
	job.Spec.SecretRef = "registry-auth"
	apiErr := apierrors.NewServiceUnavailable("apiserver unavailable")
	c, r := pendingTestReconciler(t, []client.Object{job}, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				return apiErr
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	err := reconcilePending(t, r)
	if !stderrors.Is(err, apiErr) {
		t.Fatalf("Reconcile error = %v, want the transient Secret read error returned", err)
	}
	assertJobNotFailed(t, c)
	got := getPendingJob(t, c)
	if got.Status.Phase != phasePending || !strings.Contains(got.Status.Message, "retrying") {
		t.Errorf("phase = %q message = %q, want the retry shown", got.Status.Phase, got.Status.Message)
	}
}
