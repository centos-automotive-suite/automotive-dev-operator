package imagebuild

import (
	"context"
	"fmt"
	"slices"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	pod "github.com/tektoncd/pipeline/pkg/apis/pipeline/pod"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
)

// buildCacheTaskRunSpecs gives the cache volume to the build task alone: the
// workspace's build-cache PVC, or an emptyDir when the build keeps no cache.
// Push tasks hold registry and S3 credentials, and a pod with an fsGroup, such
// as the upload pod, rewrites the group and modes of every file on a volume it
// mounts, osbuild's cached trees included. The cache can't be a second
// workspace instead: Tekton's affinity assistant rejects a TaskRun that binds
// two PVCs.
func buildCacheTaskRunSpecs(build *automotivev1alpha1.ImageBuild) []tektonv1.PipelineTaskRunSpec {
	volume := corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
	if build.Spec.BuildCachePVC != "" {
		volume = corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: build.Spec.BuildCachePVC},
		}
	}
	return []tektonv1.PipelineTaskRunSpec{{
		PipelineTaskName: tasks.PipelineTaskBuildImage,
		PodTemplate: &pod.PodTemplate{
			Volumes: []corev1.Volume{{Name: tasks.VolumeNameBuildCache, VolumeSource: volume}},
		},
	}}
}

// buildCacheNodeAffinity returns the nodes that can mount the workspace's
// build-cache volume, or nil when any can: the build keeps no cache, or its PVC
// is unbound and binds where the build task first runs. The scheduler follows a
// pod's own volumes, but only the build task mounts the cache, and its node is
// chosen by pods that don't: the first to mount the per-build PVC, which binds
// where that pod runs, and Tekton's affinity assistant, which every task pod
// follows. Those carry this as node affinity. The assistant mounts the shared
// workspace's PVC itself, so that volume needs none.
func (r *ImageBuildReconciler) buildCacheNodeAffinity(ctx context.Context, build *automotivev1alpha1.ImageBuild) (*corev1.NodeSelector, error) {
	if build.Spec.BuildCachePVC == "" {
		return nil, nil
	}
	volume, err := r.claimedVolume(ctx, build.Namespace, build.Spec.BuildCachePVC)
	if err != nil || volume == nil || volume.Spec.NodeAffinity == nil {
		return nil, err
	}
	return volume.Spec.NodeAffinity.Required, nil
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

// claimedVolume returns the volume a PVC is bound to, or nil while the PVC is
// unbound and will bind where its first consumer runs. It reads the API server:
// the build API creates a workspace's cache PVC just before the build, so the
// manager's cache may not hold it yet, and the manager caches no volumes. A PVC
// or volume that is gone fails the build, since no retry brings it back.
func (r *ImageBuildReconciler) claimedVolume(ctx context.Context, namespace, name string) (*corev1.PersistentVolume, error) {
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
	if claim.Spec.VolumeName == "" {
		return nil, nil
	}
	volume := &corev1.PersistentVolume{}
	if err := r.APIReader.Get(ctx, types.NamespacedName{Name: claim.Spec.VolumeName}, volume); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("PVC %s is bound to volume %s, which does not exist: %w", name, claim.Spec.VolumeName, errTerminalConfig)
		}
		return nil, fmt.Errorf("reading volume %s of PVC %s: %w", claim.Spec.VolumeName, name, err)
	}
	return volume, nil
}
