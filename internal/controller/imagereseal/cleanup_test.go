package imagereseal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	"github.com/go-logr/logr"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func cleanupClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(newTestScheme()).
		WithStatusSubresource(&automotivev1alpha1.ImageReseal{}).
		WithObjects(objs...).
		Build()
}

// reconcile reconciles the job every test in this file acts on.
func reconcile(t *testing.T, c client.Client) (ctrl.Result, error) {
	t.Helper()
	r := &Reconciler{Client: c, Scheme: newTestScheme(), Log: logr.Discard()}
	return r.Reconcile(context.Background(), ctrl.Request{Namespace: "test-ns", Name: "job"})
}

// Terminal cleanup deletes the Secrets the API created but never a Secret the
// requester supplied via keySecretRef, matching ImageBuild's ownership rules.
func TestReconcileFailedJobCleansUpTransientSecrets(t *testing.T) {
	transient := &corev1.Secret{
		Name:      "job-registry-auth",
		Namespace: "test-ns",
		Labels: map[string]string{
			labels.Transient:   labels.ValueTrue,
			labels.ImageReseal: "job",
		}}
	userProvided := &corev1.Secret{
		Name:        "user-seal-key",
		Namespace:   "test-ns",
		Annotations: map[string]string{labels.RequestedBy: "user"}}
	job := &automotivev1alpha1.ImageReseal{
		Name: "job", Namespace: "test-ns",
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:    "reseal",
			SecretRef:    transient.Name,
			KeySecretRef: userProvided.Name,
		},
		Status: automotivev1alpha1.ImageResealStatus{
			Phase:          phaseFailed,
			CompletionTime: &metav1.Time{Time: time.Now().Add(-time.Hour)},
		},
	}
	c := cleanupClient(t, transient, userProvided, job)

	if result, err := reconcile(t, c); err != nil || result.RequeueAfter != 0 {
		t.Fatalf("reconcile = (%v, %v), want no error and no requeue", result, err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(transient), &corev1.Secret{}); !k8serrors.IsNotFound(err) {
		t.Fatalf("transient Secret was not deleted: %v", err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(userProvided), &corev1.Secret{}); err != nil {
		t.Fatalf("user-provided Secret was deleted: %v", err)
	}
}

// A conflict from the delete's UID precondition means the name was reused by a
// newer request between the read and the delete. Like the sweep, cleanup leaves
// the replacement alone instead of requeueing for it.
func TestReconcileFailedJobLeavesReplacedSecret(t *testing.T) {
	transient := &corev1.Secret{
		Name:      "job-registry-auth",
		Namespace: "test-ns",
		UID:       "old-uid",
		Labels: map[string]string{
			labels.Transient:   labels.ValueTrue,
			labels.ImageReseal: "job",
		}}
	job := &automotivev1alpha1.ImageReseal{
		Name: "job", Namespace: "test-ns",
		Spec: automotivev1alpha1.ImageResealSpec{Operation: "reseal", SecretRef: transient.Name},
		Status: automotivev1alpha1.ImageResealStatus{
			Phase:          phaseFailed,
			CompletionTime: &metav1.Time{Time: time.Now().Add(-time.Hour)},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(newTestScheme()).
		WithStatusSubresource(&automotivev1alpha1.ImageReseal{}).
		WithObjects(transient, job).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				// The name now belongs to a newer request's Secret.
				return k8serrors.NewConflict(corev1.Resource("secrets"), obj.GetName(), errors.New("the object has been modified"))
			},
		}).
		Build()

	if result, err := reconcile(t, c); err != nil || result.RequeueAfter != 0 {
		t.Fatalf("reconcile = (%v, %v), want no error and no requeue: a replaced Secret is not retried", result, err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(transient), &corev1.Secret{}); err != nil {
		t.Fatalf("replacement Secret was deleted on conflict: %v", err)
	}
}

// The API creates the job before its transient Secrets, so a just-admitted job
// can be reconciled before they land. The run must not start until they exist.
func TestReconcilePendingJobWaitsForSetupSecrets(t *testing.T) {
	job := &automotivev1alpha1.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{
			Name: "job", Namespace: "test-ns",
			UID:         "job-uid",
			Annotations: map[string]string{labels.RequestedBy: "user"},
		},
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:    "reseal",
			Architecture: "amd64", // skip the source-image inspection
			SecretRef:    "job-registry-auth",
		},
	}
	c := cleanupClient(t, &automotivev1alpha1.OperatorConfig{
		Name:      "config",
		Namespace: controllerutils.OperatorNamespace()}, job)

	if result, err := reconcile(t, c); err != nil || result.RequeueAfter == 0 {
		t.Fatalf("reconcile of a job whose setup Secret is missing = (%+v, %v), want a requeue", result, err)
	}
	// No run started while the Secret was missing.
	runs := &tektonv1.TaskRunList{}
	if err := c.List(context.Background(), runs); err != nil {
		t.Fatal(err)
	}
	if len(runs.Items) != 0 {
		t.Fatalf("%d TaskRuns created before the setup Secret existed", len(runs.Items))
	}

	// The Secret lands; the job now starts.
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "job-registry-auth",
			Namespace: "test-ns",
			Labels: map[string]string{
				labels.Transient:   labels.ValueTrue,
				labels.ImageReseal: "job",
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: automotivev1alpha1.GroupVersion.String(),
				Kind:       "ImageReseal",
				Name:       "job",
				UID:        "job-uid",
			}},
		}}
	if err := c.Create(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile(t, c); err != nil {
		t.Fatalf("reconcile after the Secret landed: %v", err)
	}
	updated := &automotivev1alpha1.ImageReseal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "job", Namespace: "test-ns"}, updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != phaseRunning {
		t.Fatalf("phase = %q, want Running once the setup Secret exists", updated.Status.Phase)
	}
}

// A Secret under the registry-auth name that belongs to another job — a
// leftover from a deleted job of the same name, say — must never be mounted:
// the run would read the other request's credentials.
func TestReconcilePendingJobRejectsAnotherJobsSecret(t *testing.T) {
	// A Secret left by an earlier job of the same name carries the same label;
	// only the owner reference tells the jobs apart.
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "job-registry-auth",
			Namespace: "test-ns",
			Labels: map[string]string{
				labels.Transient:   labels.ValueTrue,
				labels.ImageReseal: "job",
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: automotivev1alpha1.GroupVersion.String(),
				Kind:       "ImageReseal",
				Name:       "job",
				UID:        "an-earlier-jobs-uid",
			}},
		}}
	job := &automotivev1alpha1.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{
			Name: "job", Namespace: "test-ns",
			UID:         "job-uid",
			Annotations: map[string]string{labels.RequestedBy: "user"},
		},
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:    "reseal",
			Architecture: "amd64",
			SecretRef:    foreign.Name,
		},
	}
	c := cleanupClient(t, &automotivev1alpha1.OperatorConfig{
		Name:      "config",
		Namespace: controllerutils.OperatorNamespace()}, job, foreign)

	if result, err := reconcile(t, c); err != nil || result.RequeueAfter == 0 {
		t.Fatalf("reconcile with a foreign Secret = (%+v, %v), want a requeue", result, err)
	}
	runs := &tektonv1.TaskRunList{}
	if err := c.List(context.Background(), runs); err != nil {
		t.Fatal(err)
	}
	if len(runs.Items) != 0 {
		t.Fatalf("%d TaskRuns created against another job's Secret", len(runs.Items))
	}
}

// A job whose spec names another job's transient Secret fails the setup gate,
// and its terminal cleanup must then leave that Secret alone: the other job may
// still be running and would lose its signing key. Covers both an owned Secret
// (owner reference names the other job) and an unowned one (the API could not
// set the owner reference, so only the label names the other job).
func TestReconcileFailedJobKeepsAnotherJobsTransientSecret(t *testing.T) {
	ownedByOther := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "other-seal-key",
			Namespace: "test-ns",
			Labels: map[string]string{
				labels.Transient:   labels.ValueTrue,
				labels.ImageReseal: "other",
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: automotivev1alpha1.GroupVersion.String(),
				Kind:       "ImageReseal",
				Name:       "other",
				UID:        "other-uid",
			}},
		}}
	unownedOther := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "other-seal-key-password",
			Namespace: "test-ns",
			Labels: map[string]string{
				labels.Transient:   labels.ValueTrue,
				labels.ImageReseal: "other",
			},
		}}
	other := &automotivev1alpha1.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "test-ns", UID: "other-uid"},
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:            "reseal",
			KeySecretRef:         ownedByOther.Name,
			KeyPasswordSecretRef: unownedOther.Name,
		},
		Status: automotivev1alpha1.ImageResealStatus{Phase: phaseRunning},
	}
	job := &automotivev1alpha1.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{
			Name: "job", Namespace: "test-ns",
			UID:               "job-uid",
			CreationTimestamp: metav1.Time{Time: time.Now().Add(-2 * setupSecretWait)},
			Annotations:       map[string]string{labels.RequestedBy: "user"},
		},
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:            "reseal",
			Architecture:         "amd64",
			KeySecretRef:         ownedByOther.Name,
			KeyPasswordSecretRef: unownedOther.Name,
		},
	}
	c := cleanupClient(t, &automotivev1alpha1.OperatorConfig{
		Name:      "config",
		Namespace: controllerutils.OperatorNamespace()}, ownedByOther, unownedOther, other, job)

	// The gate rejects the foreign Secret and, past the wait, fails the job.
	if _, err := reconcile(t, c); err != nil {
		t.Fatal(err)
	}
	updated := &automotivev1alpha1.ImageReseal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "job", Namespace: "test-ns"}, updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != phaseFailed {
		t.Fatalf("phase = %q, want Failed for a job naming another job's Secret", updated.Status.Phase)
	}

	// Terminal cleanup runs on the failed job; the other job's Secrets survive.
	if _, err := reconcile(t, c); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*corev1.Secret{ownedByOther, unownedOther} {
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(s), &corev1.Secret{}); err != nil {
			t.Errorf("another job's transient Secret %s was deleted: %v", s.Name, err)
		}
	}
}

// A setup Secret that never arrives must not leave the job Pending forever: once
// the wait elapses the job fails with the missing Secret named.
func TestReconcilePendingJobFailsWhenSetupSecretNeverLands(t *testing.T) {
	job := &automotivev1alpha1.ImageReseal{
		Name:              "job",
		Namespace:         "test-ns",
		CreationTimestamp: metav1.Time{Time: time.Now().Add(-2 * setupSecretWait)},
		Annotations:       map[string]string{labels.RequestedBy: "user"},
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:    "reseal",
			Architecture: "amd64",
			SecretRef:    "job-registry-auth",
		},
	}
	c := cleanupClient(t, &automotivev1alpha1.OperatorConfig{
		Name:      "config",
		Namespace: controllerutils.OperatorNamespace()}, job)

	if _, err := reconcile(t, c); err != nil {
		t.Fatal(err)
	}
	updated := &automotivev1alpha1.ImageReseal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "job", Namespace: "test-ns"}, updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase != phaseFailed {
		t.Fatalf("phase = %q, want Failed once the setup Secret is overdue", updated.Status.Phase)
	}
	if !strings.Contains(updated.Status.Message, "job-registry-auth") {
		t.Errorf("message = %q, want the missing Secret named", updated.Status.Message)
	}
}

// A directly applied job keeps its contract: any SecretRef the CR names is
// used as-is, and a missing one fails the run rather than holding the job
// Pending. Only API-admitted jobs are gated on their setup Secrets.
func TestReconcilePendingDirectJobIsNotGatedOnSecrets(t *testing.T) {
	job := &automotivev1alpha1.ImageReseal{
		Name: "job", Namespace: "test-ns",
		Spec: automotivev1alpha1.ImageResealSpec{
			Operation:    "reseal",
			Architecture: "amd64",
			KeySecretRef: "user-seal-key", // never created
		},
	}
	c := cleanupClient(t, &automotivev1alpha1.OperatorConfig{
		Name:      "config",
		Namespace: controllerutils.OperatorNamespace()}, job)

	if _, err := reconcile(t, c); err != nil {
		t.Fatal(err)
	}
	updated := &automotivev1alpha1.ImageReseal{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "job", Namespace: "test-ns"}, updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status.Phase == "" {
		t.Fatal("phase left empty: the job did not reach the reseal-task path")
	}
}
