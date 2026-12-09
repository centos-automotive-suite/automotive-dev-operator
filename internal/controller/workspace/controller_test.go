package workspace

import (
	"context"
	"slices"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	phaseRunning = "Running"
)

func newTestScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(automotivev1alpha1.AddToScheme(scheme))
	return scheme
}

func newTestReconciler(objs ...client.Object) (*Reconciler, client.Client) {
	scheme := newTestScheme()
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithStatusSubresource(&automotivev1alpha1.Workspace{}).
		Build()
	r := &Reconciler{
		Client: fakeClient,
		Scheme: scheme,
		Log:    logr.Discard(),
	}
	return r, fakeClient
}

// runningWorkspace returns a Workspace and its associated PVC and Pod,
// simulating a workspace that is already running.
func runningWorkspace(name, namespace string) (*automotivev1alpha1.Workspace, *corev1.PersistentVolumeClaim, *corev1.Pod) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Owner:        "testuser",
			Architecture: "amd64",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseRunning,
			PVCName: name + pvcSuffix,
			PodName: "workspace-" + name,
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name + pvcSuffix,
			Namespace: namespace,
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("10Gi"),
				},
			},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "workspace-" + name,
			Namespace: namespace,
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	return ws, pvc, pod
}

func TestReconcile_StopWorkspace(t *testing.T) {
	ws, pvc, pod := runningWorkspace("my-app", "default")
	ws.Spec.Stopped = true

	r, fc := newTestReconciler(ws, pvc, pod)
	ctx := context.Background()

	result, err := r.Reconcile(ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "my-app", Namespace: "default"},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Errorf("expected no requeue, got RequeueAfter=%v", result.RequeueAfter)
	}

	// Pod should be deleted
	deletedPod := &corev1.Pod{}
	err = fc.Get(ctx, types.NamespacedName{Name: "workspace-my-app", Namespace: "default"}, deletedPod)
	if err == nil {
		t.Error("expected pod to be deleted, but it still exists")
	}

	// PVC should still exist
	existingPVC := &corev1.PersistentVolumeClaim{}
	err = fc.Get(ctx, types.NamespacedName{Name: "my-app" + pvcSuffix, Namespace: "default"}, existingPVC)
	if err != nil {
		t.Errorf("expected PVC to still exist, got error: %v", err)
	}

	// Status should be "Stopped" with empty PodName
	updatedWS := &automotivev1alpha1.Workspace{}
	if err := fc.Get(ctx, types.NamespacedName{Name: "my-app", Namespace: "default"}, updatedWS); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updatedWS.Status.Phase != phaseStopped {
		t.Errorf("expected phase %q, got %q", phaseStopped, updatedWS.Status.Phase)
	}
	if updatedWS.Status.PodName != "" {
		t.Errorf("expected empty PodName when stopped, got %q", updatedWS.Status.PodName)
	}
}

func TestReconcile_StartWorkspace(t *testing.T) {
	// Workspace was stopped: has PVC but no pod, Stopped=false (just un-stopped)
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Owner:        "testuser",
			Architecture: "amd64",
			Stopped:      false,
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseStopped,
			PVCName: "my-app" + pvcSuffix,
			PodName: "",
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app" + pvcSuffix,
			Namespace: "default",
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("10Gi"),
				},
			},
		},
	}

	r, fc := newTestReconciler(ws, pvc)
	ctx := context.Background()

	result, err := r.Reconcile(ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "my-app", Namespace: "default"},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Errorf("expected no requeue, got RequeueAfter=%v", result.RequeueAfter)
	}

	// Pod should be created
	createdPod := &corev1.Pod{}
	err = fc.Get(ctx, types.NamespacedName{Name: "workspace-my-app", Namespace: "default"}, createdPod)
	if err != nil {
		t.Errorf("expected pod to be created, got error: %v", err)
	}

	// Status should show PodName and transition from Stopped
	updatedWS := &automotivev1alpha1.Workspace{}
	if err := fc.Get(ctx, types.NamespacedName{Name: "my-app", Namespace: "default"}, updatedWS); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updatedWS.Status.PodName != "workspace-my-app" {
		t.Errorf("expected PodName %q, got %q", "workspace-my-app", updatedWS.Status.PodName)
	}
	// Phase should not be "Stopped" anymore (pod is Pending since fake client doesn't simulate scheduling)
	if updatedWS.Status.Phase == phaseStopped {
		t.Error("expected phase to change from Stopped")
	}
}

func TestReconcile_StopAlreadyStopped(t *testing.T) {
	// Workspace already stopped: Stopped=true, no pod exists
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Owner:   "testuser",
			Stopped: true,
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseStopped,
			PVCName: "my-app" + pvcSuffix,
			PodName: "",
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "my-app" + pvcSuffix,
			Namespace: "default",
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("10Gi"),
				},
			},
		},
	}

	r, fc := newTestReconciler(ws, pvc)
	ctx := context.Background()

	// Should succeed without error (idempotent)
	result, err := r.Reconcile(ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "my-app", Namespace: "default"},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Errorf("expected no requeue, got RequeueAfter=%v", result.RequeueAfter)
	}

	// Phase should remain Stopped
	updatedWS := &automotivev1alpha1.Workspace{}
	if err := fc.Get(ctx, types.NamespacedName{Name: "my-app", Namespace: "default"}, updatedWS); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updatedWS.Status.Phase != phaseStopped {
		t.Errorf("expected phase %q, got %q", phaseStopped, updatedWS.Status.Phase)
	}
}

func TestReconcile_DeletedWorkspace(t *testing.T) {
	// Workspace doesn't exist — should return no error
	r, _ := newTestReconciler()
	ctx := context.Background()

	result, err := r.Reconcile(ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Name: "nonexistent", Namespace: "default"},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if result.RequeueAfter != 0 {
		t.Errorf("expected no requeue for deleted workspace, got RequeueAfter=%v", result.RequeueAfter)
	}
}

func TestReconcile_ContainerCreationFailure(t *testing.T) {
	ws, pvc, pod := runningWorkspace("broken", "default")
	ws.Status.Phase = "Creating"
	pod.Status.Phase = corev1.PodPending
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{
			Name: containerName,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
				Reason:  "CreateContainerError",
				Message: "set memory limit 4 too low",
			}},
		},
	}

	r, fc := newTestReconciler(ws, pvc, pod)
	_, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: ws.Name, Namespace: ws.Namespace},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	updated := &automotivev1alpha1.Workspace{}
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(ws), updated); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updated.Status.Phase != "Failed" {
		t.Errorf("expected phase Failed, got %q", updated.Status.Phase)
	}
	if updated.Status.Reason != automotivev1alpha1.WorkspaceReasonContainerRuntimeError {
		t.Errorf("expected reason %q, got %q", automotivev1alpha1.WorkspaceReasonContainerRuntimeError, updated.Status.Reason)
	}
	wantMessage := "container toolchain: CreateContainerError: set memory limit 4 too low"
	if updated.Status.Message != wantMessage {
		t.Errorf("expected message %q, got %q", wantMessage, updated.Status.Message)
	}
}

func TestReconcile_RecordsRestartsWhileReady(t *testing.T) {
	ws, pvc, pod := runningWorkspace("healthy", "default")
	ws.Spec.AutoPauseTimeoutMinutes = new(int32(0)) // only the restart count is under test
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name:         containerName,
		Ready:        true,
		RestartCount: 4,
		State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}}

	r, fc := newTestReconciler(ws, pvc, pod)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: ws.Name, Namespace: ws.Namespace},
	}); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	got := &corev1.Pod{}
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(pod), got); err != nil {
		t.Fatalf("failed to get pod: %v", err)
	}
	if got.Annotations[readyRestartsAnn] != "4" {
		t.Errorf("annotation %s = %q, want %q", readyRestartsAnn, got.Annotations[readyRestartsAnn], "4")
	}
}

func TestWorkspacePodStatus(t *testing.T) {
	tests := []struct {
		name        string
		pod         *corev1.Pod
		wantPhase   string
		wantReason  automotivev1alpha1.WorkspaceStatusReason
		wantMessage string
	}{
		{
			name: "running",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  containerName,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			}},
			wantPhase: "Running",
		},
		{
			name: "transient image pull failure",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: containerName,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
						Reason:  "ImagePullBackOff",
						Message: "back-off pulling image",
					}},
				}},
			}},
			wantPhase:   "Creating",
			wantReason:  automotivev1alpha1.WorkspaceReasonImagePulling,
			wantMessage: "container toolchain: ImagePullBackOff: back-off pulling image",
		},
		{
			name: "container configuration failure",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: containerName,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerConfigError",
						Message: "secret not found",
					}},
				}},
			}},
			wantPhase:   phaseFailed,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerConfigError,
			wantMessage: "container toolchain: CreateContainerConfigError: secret not found",
		},
		{
			name: "crash loop remains retryable",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: containerName,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
						Reason: "CrashLoopBackOff",
					}},
				}},
			}},
			wantPhase:   phaseCreating,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerRestarting,
			wantMessage: "container toolchain: CrashLoopBackOff",
		},
		{
			name: "main container terminated",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: containerName,
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode: 137,
						Reason:   "OOMKilled",
					}},
				}},
			}},
			wantPhase:   phaseCreating,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerRestarting,
			wantMessage: "container toolchain: OOMKilled",
		},
		{
			name: "main container keeps exiting",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:         containerName,
					RestartCount: maxWorkspaceRestarts,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
						Reason: "CrashLoopBackOff",
					}},
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode: 1,
						Reason:   "Error",
					}},
				}},
			}},
			wantPhase:   phaseFailed,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerExited,
			wantMessage: "container toolchain: restarted 3 times without becoming ready; last exit code 1 (Error)",
		},
		{
			name: "restarts before the pod was last ready don't count",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{readyRestartsAnn: "3"}},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name:         containerName,
						RestartCount: 5,
						State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
							Reason: "CrashLoopBackOff",
						}},
					}},
				},
			},
			wantPhase:   phaseCreating,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerRestarting,
			wantMessage: "container toolchain: CrashLoopBackOff",
		},
		{
			name: "crash loop after the pod was ready",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{readyRestartsAnn: "3"}},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name:         containerName,
						RestartCount: 3 + maxWorkspaceRestarts,
						State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
							Reason: "CrashLoopBackOff",
						}},
						LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
							ExitCode: 1,
							Reason:   "Error",
						}},
					}},
				},
			},
			wantPhase:   phaseFailed,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerExited,
			wantMessage: "container toolchain: restarted 3 times without becoming ready; last exit code 1 (Error)",
		},
		{
			name: "running before the agent answers",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  containerName,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			}},
			wantPhase:   phaseCreating,
			wantReason:  automotivev1alpha1.WorkspaceReasonContainerStarting,
			wantMessage: "container toolchain: waiting for the workspace agent",
		},
		{
			name: "evicted pod uses pod failure details",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase:   corev1.PodFailed,
				Reason:  "Evicted",
				Message: "node was low on memory",
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: containerName,
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode: 137,
						Reason:   "Error",
					}},
				}},
			}},
			wantPhase:   phaseFailed,
			wantReason:  automotivev1alpha1.WorkspaceReasonPodFailed,
			wantMessage: "pod: Evicted: node was low on memory",
		},
		{
			name: "successful init container",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				InitContainerStatuses: []corev1.ContainerStatus{{
					Name: "workspace-init",
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode: 0,
						Reason:   "Completed",
					}},
				}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  containerName,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			}},
			wantPhase: "Running",
		},
		{
			name: "unschedulable",
			pod: &corev1.Pod{Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				Conditions: []corev1.PodCondition{{
					Type:    corev1.PodScheduled,
					Status:  corev1.ConditionFalse,
					Reason:  "Unschedulable",
					Message: "insufficient cpu",
				}},
			}},
			wantPhase:   "Creating",
			wantReason:  automotivev1alpha1.WorkspaceReasonScheduling,
			wantMessage: "pod: Unschedulable: insufficient cpu",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			phase, reason, message := workspacePodStatus(tt.pod)
			if phase != tt.wantPhase {
				t.Errorf("workspacePodStatus() phase = %q, want %q", phase, tt.wantPhase)
			}
			if reason != tt.wantReason {
				t.Errorf("workspacePodStatus() reason = %q, want %q", reason, tt.wantReason)
			}
			if message != tt.wantMessage {
				t.Errorf("workspacePodStatus() message = %q, want %q", message, tt.wantMessage)
			}
		})
	}
}

func TestSetStatus_StoppedClearsPodName(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-ws",
			Namespace: "default",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseRunning,
			PodName: "workspace-test-ws",
		},
	}

	r, fc := newTestReconciler(ws)
	ctx := context.Background()

	err := r.setStatus(ctx, ws, phaseStopped, "", "")
	if err != nil {
		t.Fatalf("setStatus() error = %v", err)
	}

	updated := &automotivev1alpha1.Workspace{}
	if err := fc.Get(ctx, types.NamespacedName{Name: "test-ws", Namespace: "default"}, updated); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updated.Status.PodName != "" {
		t.Errorf("expected PodName to be cleared, got %q", updated.Status.PodName)
	}
	if updated.Status.Phase != phaseStopped {
		t.Errorf("expected phase %q, got %q", phaseStopped, updated.Status.Phase)
	}
}

func TestSetStatus_RunningSetsPodName(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-ws",
			Namespace: "default",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseStopped,
			PodName: "",
		},
	}

	r, fc := newTestReconciler(ws)
	ctx := context.Background()

	err := r.setStatus(ctx, ws, phaseRunning, "", "")
	if err != nil {
		t.Fatalf("setStatus() error = %v", err)
	}

	updated := &automotivev1alpha1.Workspace{}
	if err := fc.Get(ctx, types.NamespacedName{Name: "test-ws", Namespace: "default"}, updated); err != nil {
		t.Fatalf("failed to get workspace: %v", err)
	}
	if updated.Status.PodName != "workspace-test-ws" {
		t.Errorf("expected PodName %q, got %q", "workspace-test-ws", updated.Status.PodName)
	}
	if updated.Status.Phase != phaseRunning {
		t.Errorf("expected phase %q, got %q", phaseRunning, updated.Status.Phase)
	}
}

func TestSetStatus_NoOpWhenUnchanged(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-ws",
			Namespace: "default",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			Phase:   phaseStopped,
			PodName: "",
			Message: "",
		},
	}

	r, _ := newTestReconciler(ws)
	ctx := context.Background()

	// Should be a no-op — same phase, same message, same podName
	err := r.setStatus(ctx, ws, phaseStopped, "", "")
	if err != nil {
		t.Fatalf("setStatus() error = %v", err)
	}
}

func TestEnsurePod_RejectsDisallowedImage(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "rogue-ws",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Owner:        "testuser",
			Architecture: "amd64",
			Image:        "quay.io/evil/rogue:latest",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			PVCName: "rogue-ws-workspace",
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "rogue-ws-workspace",
			Namespace: "default",
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("10Gi"),
				},
			},
		},
	}

	oc := &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "config",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.OperatorConfigSpec{
			Workspaces: &automotivev1alpha1.WorkspacesConfig{
				AllowedImages: []string{"quay.io/centos-automotive/*"},
			},
		},
	}

	r, _ := newTestReconciler(ws, pvc, oc)
	ctx := context.Background()

	_, err := r.ensurePod(ctx, ws, r.Log)
	if err == nil {
		t.Fatal("expected ensurePod to reject disallowed image, got nil error")
	}
	if !strings.Contains(err.Error(), "not in the allowed images list") {
		t.Errorf("expected 'not in the allowed images list' error, got: %v", err)
	}
}

func TestEnsurePod_SkipsVerifyWhenDisabled(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "verified-ws",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Owner:        "testuser",
			Architecture: "amd64",
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			PVCName: "verified-ws-workspace",
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "verified-ws-workspace",
			Namespace: "default",
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("10Gi"),
				},
			},
		},
	}
	// OperatorConfig with imageVerify=false — signature check should be skipped
	oc := &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "config",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.OperatorConfigSpec{
			Workspaces: &automotivev1alpha1.WorkspacesConfig{
				ImageVerify:    false,
				ToolchainImage: "quay.io/centos-automotive/automotive-osbuild-worker:latest",
				AllowedImages:  []string{"quay.io/centos-automotive/*"},
			},
		},
	}

	r, _ := newTestReconciler(ws, pvc, oc)
	ctx := context.Background()

	pod, err := r.ensurePod(ctx, ws, r.Log)
	if err != nil {
		t.Fatalf("expected ensurePod to succeed with imageVerify=false, got: %v", err)
	}
	if pod == nil {
		t.Fatal("expected pod to be created")
	}
}

// A failed OperatorConfig read must not skip the image checks.
func TestEnsurePod_FailsWhenOperatorConfigUnreadable(t *testing.T) {
	ws, pvc, _ := runningWorkspace("config-error-ws", "default")
	scheme := newTestScheme()
	fc := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ws, pvc).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*automotivev1alpha1.OperatorConfig); ok {
					return k8serrors.NewServiceUnavailable("apiserver unavailable")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()
	r := &Reconciler{Client: fc, Scheme: scheme, Log: logr.Discard()}
	ctx := context.Background()

	if _, err := r.ensurePod(ctx, ws, r.Log); !k8serrors.IsServiceUnavailable(err) {
		t.Fatalf("ensurePod error = %v, want the OperatorConfig read error", err)
	}
	err := fc.Get(ctx, types.NamespacedName{Namespace: ws.Namespace, Name: "workspace-" + ws.Name}, &corev1.Pod{})
	if !k8serrors.IsNotFound(err) {
		t.Fatalf("pod created without reading OperatorConfig: %v", err)
	}
}

// Without workspaces config only the default toolchain image is allowed.
func TestEnsurePod_RejectsCustomImageWithoutWorkspacesConfig(t *testing.T) {
	tests := []struct {
		name string
		objs []client.Object
	}{
		{name: "no OperatorConfig"},
		{name: "OperatorConfig without workspaces", objs: []client.Object{&automotivev1alpha1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "default"},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws, pvc, _ := runningWorkspace("custom-image-ws", "default")
			ws.Spec.Image = "quay.io/evil/rogue:latest"
			r, fc := newTestReconciler(append([]client.Object{ws, pvc}, tt.objs...)...)
			ctx := context.Background()

			_, err := r.ensurePod(ctx, ws, r.Log)
			if err == nil || !strings.Contains(err.Error(), "not in the allowed images list") {
				t.Fatalf("ensurePod error = %v, want 'not in the allowed images list'", err)
			}
			err = fc.Get(ctx, types.NamespacedName{Namespace: ws.Namespace, Name: "workspace-" + ws.Name}, &corev1.Pod{})
			if !k8serrors.IsNotFound(err) {
				t.Fatalf("pod created with a disallowed image: %v", err)
			}
		})
	}
}

func TestBuildPod_PreservesWorkspaceConfig(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-ws",
			Namespace: "default",
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Architecture:  "amd64",
			Image:         "quay.io/test/toolchain:latest",
			LeaseID:       "lease-123",
			TmpfsBuildDir: true,
		},
		Status: automotivev1alpha1.WorkspaceStatus{
			PVCName: "test-ws-workspace",
		},
	}

	r := &Reconciler{Scheme: newTestScheme()}
	pod := r.buildPod(ws, nil)

	if pod.Name != "workspace-test-ws" {
		t.Errorf("expected pod name %q, got %q", "workspace-test-ws", pod.Name)
	}

	// Check arch affinity
	terms := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) == 0 || terms[0].MatchExpressions[0].Values[0] != "amd64" {
		t.Error("expected amd64 node affinity")
	}

	// Check lease env var
	foundLease := false
	for _, env := range pod.Spec.Containers[0].Env {
		if env.Name == "JMP_LEASE" && env.Value == "lease-123" {
			foundLease = true
		}
	}
	if !foundLease {
		t.Error("expected JMP_LEASE env var")
	}

	// Check tmpfs volume
	foundTmpfs := false
	for _, v := range pod.Spec.Volumes {
		if v.Name == "tmpfs-build" && v.EmptyDir != nil && v.EmptyDir.Medium == corev1.StorageMediumMemory {
			foundTmpfs = true
		}
	}
	if !foundTmpfs {
		t.Error("expected tmpfs-build volume")
	}
}

// A workspace without resources of its own, such as one created for a build,
// gets the OperatorConfig's workspace defaults.
func TestBuildPod_Resources(t *testing.T) {
	configured := &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("2"),
			corev1.ResourceMemory: resource.MustParse("4Gi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("8Gi"),
		},
	}
	own := &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")},
	}
	fixed := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
	}

	tests := []struct {
		name      string
		resources *corev1.ResourceRequirements
		wsConfig  *automotivev1alpha1.WorkspacesConfig
		want      corev1.ResourceRequirements
	}{
		{
			name:     "configured defaults when the workspace sets none",
			wsConfig: &automotivev1alpha1.WorkspacesConfig{Resources: configured},
			want:     *configured,
		},
		{
			name:      "workspace resources win over configured defaults",
			resources: own,
			wsConfig:  &automotivev1alpha1.WorkspacesConfig{Resources: configured},
			want:      *own,
		},
		{
			name: "fixed defaults without workspaces config",
			want: fixed,
		},
		{
			name:     "fixed defaults when workspaces config sets no resources",
			wsConfig: &automotivev1alpha1.WorkspacesConfig{},
			want:     fixed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := &automotivev1alpha1.Workspace{
				ObjectMeta: metav1.ObjectMeta{Name: "test-ws", Namespace: "default"},
				Spec: automotivev1alpha1.WorkspaceSpec{
					Architecture: "amd64",
					Resources:    tt.resources,
				},
				Status: automotivev1alpha1.WorkspaceStatus{PVCName: "test-ws-workspace"},
			}
			operatorConfig := &automotivev1alpha1.OperatorConfig{
				Spec: automotivev1alpha1.OperatorConfigSpec{Workspaces: tt.wsConfig},
			}
			pod := (&Reconciler{Scheme: newTestScheme()}).buildPod(ws, operatorConfig)
			if got := pod.Spec.Containers[0].Resources; !equality.Semantic.DeepEqual(got, tt.want) {
				t.Errorf("workspace container resources = %v, want %v", got, tt.want)
			}
		})
	}
}

// Workspace users share a namespace, and every service account there can pull
// from the internal registry, so a mounted token would let a workspace read
// other users' build outputs. Nothing in the pod needs it.
func TestBuildPod_DoesNotMountServiceAccountToken(t *testing.T) {
	for _, image := range []string{"", "quay.io/example/custom:latest"} {
		ws := &automotivev1alpha1.Workspace{
			ObjectMeta: metav1.ObjectMeta{Name: "test-ws", Namespace: "default"},
			Spec: automotivev1alpha1.WorkspaceSpec{
				Architecture: "amd64",
				Image:        image,
			},
			Status: automotivev1alpha1.WorkspaceStatus{PVCName: "test-ws-workspace"},
		}
		pod := (&Reconciler{Scheme: newTestScheme()}).buildPod(ws, nil)
		if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
			t.Errorf("image %q: AutomountServiceAccountToken = %v, want false", image, pod.Spec.AutomountServiceAccountToken)
		}
		if pod.Spec.ServiceAccountName != workspaceServiceAccountName {
			t.Errorf("image %q: ServiceAccountName = %q, want %q", image, pod.Spec.ServiceAccountName, workspaceServiceAccountName)
		}
	}
}

func TestBuildPod_SecurityContext(t *testing.T) {
	toolchainImage := automotivev1alpha1.DefaultToolchainImage
	customImage := "quay.io/example/custom:latest"

	makeWorkspace := func(image string) *automotivev1alpha1.Workspace {
		return &automotivev1alpha1.Workspace{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-ws",
				Namespace: "default",
			},
			Spec: automotivev1alpha1.WorkspaceSpec{
				Architecture: "amd64",
				Image:        image,
			},
			Status: automotivev1alpha1.WorkspaceStatus{
				PVCName: "test-ws-workspace",
			},
		}
	}

	tests := []struct {
		name           string
		image          string
		operatorConfig *automotivev1alpha1.OperatorConfig
	}{
		{
			name: "without OperatorConfig",
		},
		{
			name:           "with uninitialized OperatorConfig status",
			operatorConfig: &automotivev1alpha1.OperatorConfig{},
		},
		{
			name:  "custom image without OperatorConfig",
			image: customImage,
		},
		{
			name:           "custom image with OperatorConfig",
			image:          customImage,
			operatorConfig: &automotivev1alpha1.OperatorConfig{},
		},
		{
			name:           "explicit default toolchain image",
			image:          toolchainImage,
			operatorConfig: &automotivev1alpha1.OperatorConfig{},
		},
		{
			name: "configured toolchain image",
			operatorConfig: &automotivev1alpha1.OperatorConfig{
				Spec: automotivev1alpha1.OperatorConfigSpec{
					Workspaces: &automotivev1alpha1.WorkspacesConfig{ToolchainImage: customImage},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws := makeWorkspace(tt.image)

			r := &Reconciler{Scheme: newTestScheme()}
			pod := r.buildPod(ws, tt.operatorConfig)
			if pod.Spec.HostUsers == nil || *pod.Spec.HostUsers {
				t.Fatal("workspace must explicitly require a pod user namespace")
			}

			secCtx := pod.Spec.Containers[0].SecurityContext
			if secCtx == nil {
				t.Fatal("expected SecurityContext to be set")
			}

			if ptr.Deref(secCtx.Privileged, false) {
				t.Error("workspace must not be privileged")
			}
			if !ptr.Deref(secCtx.AllowPrivilegeEscalation, false) {
				t.Error("nested containers require privilege escalation within the user namespace")
			}
			if ptr.Deref(secCtx.ProcMount, corev1.DefaultProcMount) != corev1.UnmaskedProcMount {
				t.Error("nested containers require an unmasked proc mount within the user namespace")
			}
			if secCtx.Capabilities == nil {
				t.Fatal("expected explicit capabilities for nested containers")
			}
			if !slices.Contains(secCtx.Capabilities.Drop, corev1.Capability("ALL")) {
				t.Error("workspace must drop all default capabilities")
			}
			if !slices.Contains(secCtx.Capabilities.Add, corev1.Capability("SYS_ADMIN")) {
				t.Error("persistent overlays require SYS_ADMIN within the user namespace")
			}
			for _, init := range pod.Spec.InitContainers {
				if init.SecurityContext != nil && ptr.Deref(init.SecurityContext.Privileged, false) {
					t.Errorf("init container %q must not be privileged", init.Name)
				}
			}
		})
	}
}

// The build API serves /workspace/export to builds. The init container
// prepares it for every image, owned like the other workspace dirs.
func TestBuildPod_InitPreparesExportDir(t *testing.T) {
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{Name: "test-ws", Namespace: "default"},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Architecture: "amd64",
			Image:        "quay.io/example/custom:latest",
		},
		Status: automotivev1alpha1.WorkspaceStatus{PVCName: "test-ws-workspace"},
	}
	pod := (&Reconciler{Scheme: newTestScheme()}).buildPod(ws, nil)
	if len(pod.Spec.InitContainers) == 0 {
		t.Fatal("expected an init container")
	}
	script := strings.ReplaceAll(strings.Join(pod.Spec.InitContainers[0].Command, " "), "\\\n", " ")
	for _, prefix := range []string{"mkdir -p /workspace/src", "chown -R 1000:1000"} {
		found := false
		for line := range strings.SplitSeq(script, "\n") {
			if strings.HasPrefix(line, prefix) {
				found = true
				if !strings.Contains(line+" ", " /workspace/export ") {
					t.Errorf("%q does not include /workspace/export", line)
				}
			}
		}
		if !found {
			t.Errorf("init script has no %q statement", prefix)
		}
	}
}
