package imagebuild

import (
	"context"
	"fmt"
	"maps"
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

// buildNodeSelector returns the node selector for a build's pods: the
// configured one, narrowed to nodes that can mount the workspace's build-cache
// volume and sharedClaim's. Tekton's affinity assistant follows the shared
// workspace's volume by itself, but knows nothing of the cache volume, which
// the build task alone mounts, and passes on only the node selector. A build
// without a cache needs nothing more. sharedClaim names the per-build PVC once
// it holds the build's inputs; the pod that first mounts it passes "", since
// the PVC binds wherever that pod runs.
func (r *ImageBuildReconciler) buildNodeSelector(ctx context.Context, build *automotivev1alpha1.ImageBuild, config *automotivev1alpha1.OperatorConfig, sharedClaim string) (map[string]string, error) {
	var configured map[string]string
	if config.Spec.OSBuilds != nil {
		configured = config.Spec.OSBuilds.NodeSelector
	}
	if build.Spec.BuildCachePVC == "" {
		return configured, nil
	}
	claims := []string{build.Spec.BuildCachePVC}
	if sharedClaim != "" {
		claims = append(claims, sharedClaim)
	}
	volumes := make([]*corev1.PersistentVolume, 0, len(claims))
	for _, claim := range claims {
		volume, err := r.claimedVolume(ctx, build.Namespace, claim)
		if err != nil {
			return nil, err
		}
		if volume != nil {
			volumes = append(volumes, volume)
		}
	}
	return nodeSelectorFor(configured, volumes)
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

// labelValues maps node labels to the values a node may have for each.
type labelValues map[string][]string

// and returns the labels a and b both allow, or false when they allow no node.
func (a labelValues) and(b labelValues) (labelValues, bool) {
	both := make(labelValues, len(a)+len(b))
	maps.Copy(both, a)
	for key, values := range b {
		if have, ok := both[key]; ok {
			values = slices.DeleteFunc(slices.Clone(have), func(value string) bool { return !slices.Contains(values, value) })
		}
		if len(values) == 0 {
			return nil, false
		}
		both[key] = values
	}
	return both, true
}

// nodeSelectorFor narrows the configured node selector to nodes that can mount
// every volume. A volume's required node affinity may offer a choice, such as
// either zone of a regional disk, which a node selector cannot, so it takes the
// first choice that the configured selector and the other volumes allow. A node
// selector can only require label values, so affinity on node fields or with
// operators other than In fails the build.
func nodeSelectorFor(configured map[string]string, volumes []*corev1.PersistentVolume) (map[string]string, error) {
	start := make(labelValues, len(configured))
	for key, value := range configured {
		start[key] = []string{value}
	}
	options := []labelValues{start}
	for _, volume := range volumes {
		terms, err := volumeTerms(volume)
		if err != nil {
			return nil, err
		}
		var narrowed []labelValues
		for _, option := range options {
			for _, term := range terms {
				if both, ok := option.and(term); ok {
					narrowed = append(narrowed, both)
				}
			}
		}
		if len(narrowed) == 0 {
			return nil, fmt.Errorf("no node that osBuilds.nodeSelector %v allows can mount both volume %s and the build's other volumes: %w", configured, volume.Name, errTerminalConfig)
		}
		options = narrowed
	}
	selector := make(map[string]string, len(options[0]))
	for key, values := range options[0] {
		selector[key] = values[0]
	}
	return selector, nil
}

// volumeTerms returns the choices a volume's required node affinity offers, one
// per term: a node with the labels of any one term can mount the volume.
func volumeTerms(volume *corev1.PersistentVolume) ([]labelValues, error) {
	affinity := volume.Spec.NodeAffinity
	if affinity == nil || affinity.Required == nil {
		return []labelValues{{}}, nil
	}
	unsupported := fmt.Errorf("volume %s has node affinity a node selector cannot express: %w", volume.Name, errTerminalConfig)
	terms := make([]labelValues, 0, len(affinity.Required.NodeSelectorTerms))
	for _, term := range affinity.Required.NodeSelectorTerms {
		if len(term.MatchFields) > 0 {
			return nil, unsupported
		}
		labels, satisfiable := labelValues{}, true
		for _, requirement := range term.MatchExpressions {
			if requirement.Operator != corev1.NodeSelectorOpIn {
				return nil, unsupported
			}
			if satisfiable {
				labels, satisfiable = labels.and(labelValues{requirement.Key: requirement.Values})
			}
		}
		if satisfiable {
			terms = append(terms, labels)
		}
	}
	return terms, nil
}
