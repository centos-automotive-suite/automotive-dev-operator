package imagebuild

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	pod "github.com/tektoncd/pipeline/pkg/apis/pipeline/pod"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
)

// errBuildCacheUnbound reports a cache PVC that has not bound and binds on its
// own, so where it can be mounted is unknown until it does.
var errBuildCacheUnbound = errors.New("build cache PVC is not bound yet")

// buildCacheBindTimeout is how long a build waits for its cache to bind.
const buildCacheBindTimeout = 10 * time.Minute

// waitForBuildCache retries a build whose cache has not bound, and fails it
// once the cache has had buildCacheBindTimeout to bind. The build has no pods
// while it waits, so no upload or Tekton timeout would end it.
func (r *ImageBuildReconciler) waitForBuildCache(ctx context.Context, imageBuild *automotivev1alpha1.ImageBuild, err error) (ctrl.Result, error) {
	if time.Since(imageBuild.CreationTimestamp.Time) < buildCacheBindTimeout {
		r.buildLogger(imageBuild).Info("Waiting for the build cache to bind before placing the build", "reason", err.Error())
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, r.updateStatus(ctx, imageBuild, phaseFailed, fmt.Sprintf(
		"Build cache PVC %s did not bind within %d minutes", imageBuild.Spec.BuildCachePVC, int(buildCacheBindTimeout.Minutes())))
}

// buildTaskRunSpecs gives the cache and seed volumes to the build task alone.
// The cache is the workspace's build-cache PVC, or an emptyDir when the build
// keeps no cache; the seed is described at seedVolume.
// Push tasks hold registry and S3 credentials, and a pod with an fsGroup, such
// as the upload pod, rewrites the group and modes of every file on a volume it
// mounts, osbuild's cached trees included. The cache can't be a second
// workspace instead: Tekton's affinity assistant rejects a TaskRun that binds
// two PVCs.
func buildTaskRunSpecs(build *automotivev1alpha1.ImageBuild, seed *automotivev1alpha1.BuildSeedStatus) []tektonv1.PipelineTaskRunSpec {
	volume := corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
	if build.Spec.BuildCachePVC != "" {
		volume = corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: build.Spec.BuildCachePVC},
		}
	}
	return []tektonv1.PipelineTaskRunSpec{{
		PipelineTaskName: tasks.PipelineTaskBuildImage,
		PodTemplate: &pod.PodTemplate{
			Volumes: []corev1.Volume{{Name: tasks.VolumeNameBuildCache, VolumeSource: volume}, seedVolume(seed)},
		},
	}}
}

// buildCacheNodeAffinity returns the nodes that can mount the workspace's
// build-cache volume, or nil when any can. The scheduler follows a pod's own
// volumes, but only the build task mounts the cache, and its node is chosen by
// pods that don't: the upload pod, the first to mount the per-build PVC, which
// binds where that pod runs, and Tekton's affinity assistant, which every task
// pod follows. Those carry this as node affinity. The assistant mounts the
// shared workspace's PVC itself, so that volume needs none.
func (r *ImageBuildReconciler) buildCacheNodeAffinity(ctx context.Context, build *automotivev1alpha1.ImageBuild) (*corev1.NodeSelector, error) {
	if build.Spec.BuildCachePVC == "" {
		return nil, nil
	}
	claim, err := r.liveClaim(ctx, build.Namespace, build.Spec.BuildCachePVC)
	if err != nil {
		return nil, err
	}
	if claim.Spec.VolumeName == "" {
		return r.unboundClaimNodes(ctx, claim)
	}
	return r.boundClaimNodes(ctx, claim)
}

// andNodeSelectors returns the selector of the nodes both a and b allow, where
// nil allows every node. A selector allows a node that any one of its terms
// allows, so the result pairs every term of a with every term of b.
func andNodeSelectors(a, b *corev1.NodeSelector) *corev1.NodeSelector {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	terms := make([]corev1.NodeSelectorTerm, 0, len(a.NodeSelectorTerms)*len(b.NodeSelectorTerms))
	for _, x := range a.NodeSelectorTerms {
		for _, y := range b.NodeSelectorTerms {
			terms = append(terms, corev1.NodeSelectorTerm{
				MatchExpressions: slices.Concat(x.MatchExpressions, y.MatchExpressions),
				MatchFields:      slices.Concat(x.MatchFields, y.MatchFields),
			})
		}
	}
	return &corev1.NodeSelector{NodeSelectorTerms: terms}
}

// liveClaim reads a PVC from the API server: the build API creates a
// workspace's cache PVC just before the build, so the manager's cache may not
// hold it yet. The manager caches no volumes or storage classes either. A PVC,
// volume or class that is gone fails the build, since no retry brings it back.
func (r *ImageBuildReconciler) liveClaim(ctx context.Context, namespace, name string) (*corev1.PersistentVolumeClaim, error) {
	claim := &corev1.PersistentVolumeClaim{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, claim); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("PVC %s does not exist: %w", name, errTerminalConfig)
		}
		return nil, fmt.Errorf("reading PVC %s: %w", name, err)
	}
	if claim.DeletionTimestamp != nil {
		return nil, fmt.Errorf("PVC %s is being deleted: %w", name, errTerminalConfig)
	}
	return claim, nil
}

// boundClaimNodes returns the nodes that can mount a bound PVC's volume, or nil
// when any can.
func (r *ImageBuildReconciler) boundClaimNodes(ctx context.Context, claim *corev1.PersistentVolumeClaim) (*corev1.NodeSelector, error) {
	volume := &corev1.PersistentVolume{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Name: claim.Spec.VolumeName}, volume); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("PVC %s is bound to volume %s, which does not exist: %w", claim.Name, claim.Spec.VolumeName, errTerminalConfig)
		}
		return nil, fmt.Errorf("reading volume %s of PVC %s: %w", claim.Spec.VolumeName, claim.Name, err)
	}
	if volume.Spec.NodeAffinity == nil {
		return nil, nil
	}
	return volume.Spec.NodeAffinity.Required, nil
}

// unboundClaimNodes returns the nodes that will be able to mount an unbound
// PVC, or nil when any will. If its class waits for the first consumer, the
// PVC binds where the build task first runs, within the class's allowed
// topologies. Any other PVC binds on its own, wherever its provisioner or a
// matching volume puts it, so it fails with errBuildCacheUnbound until then.
func (r *ImageBuildReconciler) unboundClaimNodes(ctx context.Context, claim *corev1.PersistentVolumeClaim) (*corev1.NodeSelector, error) {
	unbound := fmt.Errorf("%w: %s", errBuildCacheUnbound, claim.Name)
	className := ptr.Deref(claim.Spec.StorageClassName, "")
	if className == "" {
		return nil, unbound
	}
	class := &storagev1.StorageClass{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Name: className}, class); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("PVC %s asks for storage class %s, which does not exist: %w", claim.Name, className, errTerminalConfig)
		}
		return nil, fmt.Errorf("reading storage class %s of PVC %s: %w", className, claim.Name, err)
	}
	if ptr.Deref(class.VolumeBindingMode, storagev1.VolumeBindingImmediate) != storagev1.VolumeBindingWaitForFirstConsumer {
		return nil, unbound
	}
	return topologyNodes(class.AllowedTopologies), nil
}

// topologyNodes returns the nodes a storage class's allowed topologies admit,
// or nil when the class allows every node. Each topology term becomes a node
// selector term, so a node in any of them qualifies.
func topologyNodes(topologies []corev1.TopologySelectorTerm) *corev1.NodeSelector {
	if len(topologies) == 0 {
		return nil
	}
	terms := make([]corev1.NodeSelectorTerm, 0, len(topologies))
	for _, topology := range topologies {
		requirements := make([]corev1.NodeSelectorRequirement, 0, len(topology.MatchLabelExpressions))
		for _, label := range topology.MatchLabelExpressions {
			requirements = append(requirements, corev1.NodeSelectorRequirement{Key: label.Key, Operator: corev1.NodeSelectorOpIn, Values: label.Values})
		}
		terms = append(terms, corev1.NodeSelectorTerm{MatchExpressions: requirements})
	}
	return &corev1.NodeSelector{NodeSelectorTerms: terms}
}
