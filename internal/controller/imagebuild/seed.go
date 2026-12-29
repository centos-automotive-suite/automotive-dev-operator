package imagebuild

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// resolveSeed decides a build's seed. A build a seed applies to is offered
// the seed published for its tag, and publishes its build root to that tag
// if the seed lacks it. Other builds, every build while config turns the
// shared build cache off, and every build on a cluster without the
// ImageStream API have none (nil). A seed only makes a build faster, so one
// whose ImageStream cannot be read or created runs without it, and an event
// says why. A build that could not start with its seed mounts no other, but
// still publishes: that replaces a seed the registry lost.
func (r *ImageBuildReconciler) resolveSeed(ctx context.Context, build *automotivev1alpha1.ImageBuild, config *automotivev1alpha1.OSBuildsConfig) *automotivev1alpha1.BuildSeedStatus {
	if !seed.Applies(&build.Spec) || !config.SharedBuildCacheEnabled() {
		return nil
	}
	if seedUnusable(build.Status.Seed) {
		return build.Status.Seed
	}
	status, err := r.publishedSeed(ctx, build, config)
	if err != nil {
		r.buildLogger(build).Error(err, "Building without the shared build cache")
		r.emitEventf(build, corev1.EventTypeWarning, eventReasonSeedSkipped, "Building without the shared build cache: %v", err)
		return nil
	}
	return status
}

// publishedSeed is the seed published for a build's tag, or nil on a cluster
// without the ImageStream API.
func (r *ImageBuildReconciler) publishedSeed(ctx context.Context, build *automotivev1alpha1.ImageBuild, config *automotivev1alpha1.OSBuildsConfig) (*automotivev1alpha1.BuildSeedStatus, error) {
	ttl, err := config.GetSharedBuildCacheTTL()
	if err != nil {
		return nil, err
	}
	status := &automotivev1alpha1.BuildSeedStatus{Tag: seed.Tag(&build.Spec), Result: automotivev1alpha1.SeedUnavailable}
	stream := seed.NewStream(build.Namespace)
	// Read uncached: the cached client would start a watch on every ImageStream.
	err = r.APIReader.Get(ctx, client.ObjectKeyFromObject(stream), stream)
	switch {
	case meta.IsNoMatchError(err):
		return nil, nil
	case errors.IsNotFound(err):
		// The build will publish the stream's first seed, and build pods may
		// push to an ImageStream but not create one.
		if err := r.Create(ctx, stream); err != nil && !errors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("failed to create the %s ImageStream: %w", tasks.SeedStreamName, err)
		}
		return status, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get the %s ImageStream: %w", tasks.SeedStreamName, err)
	}
	for _, tag := range stream.Status.Tags {
		if tag.Tag == status.Tag && len(tag.Items) > 0 && !seed.Expired(tag.Items[0].Created.Time, time.Now(), ttl) {
			status.Image, status.Result = seed.Repository(build.Namespace)+"@"+tag.Items[0].Image, automotivev1alpha1.SeedOffered
		}
	}
	return status, nil
}

// seedUnusable reports whether the build was given a seed its pod could not
// start with.
func seedUnusable(status *automotivev1alpha1.BuildSeedStatus) bool {
	return status != nil && status.Result == automotivev1alpha1.SeedUnusable
}

// restartWithoutSeed starts a build again without the seed that its run could
// not start with. It records that in the status, which keeps the seed from the
// next run, and only then deletes the run: a build whose run is gone gets a new
// one. When any of this fails, the next reconcile finds the failed run again, or
// none, and carries on from there.
func (r *ImageBuildReconciler) restartWithoutSeed(ctx context.Context, build *automotivev1alpha1.ImageBuild, run *tektonv1.PipelineRun, buildTask *tektonv1.TaskRun) (ctrl.Result, error) {
	unusable := seedFromParams(run.Spec.Params)
	unusable.Result = automotivev1alpha1.SeedUnusable
	changed := false
	if err := r.updateStatus(ctx, build, build.Status.Phase, build.Status.Message, func(fresh *automotivev1alpha1.ImageBuild) {
		changed = !seedUnusable(fresh.Status.Seed)
		fresh.Status.Seed = unusable
	}); err != nil {
		return ctrl.Result{}, err
	}
	if changed {
		r.emitEventf(build, corev1.EventTypeWarning, eventReasonSeedSkipped, "%s",
			taskRunFailureMessage(buildTask, "Starting the build again without the shared build cache"))
	}
	if err := r.Delete(ctx, run); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, fmt.Errorf("failed to delete PipelineRun %s: %w", run.Name, err)
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// seedMount is the seed image the build task mounts, or "" for none.
func seedMount(status *automotivev1alpha1.BuildSeedStatus) string {
	if status == nil || status.Result != automotivev1alpha1.SeedOffered {
		return ""
	}
	return status.Image
}

// seedParams pass the build's seed to the build task: the image it mounts,
// the tag it publishes to, the mirrors whose packages it may publish and how
// many seconds the tag lasts.
func seedParams(namespace string, status *automotivev1alpha1.BuildSeedStatus, config *automotivev1alpha1.OSBuildsConfig) ([]tektonv1.Param, error) {
	publish, shared, seconds := "", "", ""
	if status != nil {
		ttl, err := config.GetSharedBuildCacheTTL()
		if err != nil {
			return nil, err
		}
		publish = seed.Repository(namespace) + ":" + status.Tag
		shared = strings.Join(config.GetSharedBuildCacheRepositories(), " ")
		// Fractions kept: a TTL below a second is not 0, which turns expiry off.
		seconds = strconv.FormatFloat(ttl.Seconds(), 'f', -1, 64)
	}
	return []tektonv1.Param{
		stringParam("seed-ref", seedMount(status)),
		stringParam("seed-publish-ref", publish),
		stringParam("seed-repositories", shared),
		stringParam("seed-ttl", seconds),
	}, nil
}

// seedFromParams is the seed that seedParams passed to a run, or nil for none.
func seedFromParams(params tektonv1.Params) *automotivev1alpha1.BuildSeedStatus {
	publish := paramValue(params, "seed-publish-ref")
	if publish == "" {
		return nil
	}
	status := &automotivev1alpha1.BuildSeedStatus{Tag: publish[strings.LastIndex(publish, ":")+1:], Result: automotivev1alpha1.SeedUnavailable}
	if image := paramValue(params, "seed-ref"); image != "" {
		status.Image, status.Result = image, automotivev1alpha1.SeedOffered
	}
	return status
}

// seedVolume is the build task's seed: the image pinned by digest, or an
// empty directory for a build without one.
func seedVolume(status *automotivev1alpha1.BuildSeedStatus) corev1.Volume {
	source := corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
	if ref := seedMount(status); ref != "" {
		source = corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: ref, PullPolicy: corev1.PullIfNotPresent}}
	}
	return corev1.Volume{Name: tasks.VolumeNameSeed, VolumeSource: source}
}

// seedReport is what the build step reports about the build's seed in
// build-timing.
type seedReport struct {
	Result      automotivev1alpha1.SeedResult       `json:"result"`
	Publication *automotivev1alpha1.SeedPublication `json:"publication"`
}

// observeSeed records on a build's seed what the build step reports became of
// it. The status schema has no other results, so one the controller does not
// know is left out instead of failing the whole status.
func observeSeed(status *automotivev1alpha1.ImageBuildStatus, report *seedReport) {
	if report == nil || status.Seed == nil {
		return
	}
	switch report.Result {
	case automotivev1alpha1.SeedHit, automotivev1alpha1.SeedMiss:
		status.Seed.Result = report.Result
	}
	if report.Publication == nil {
		return
	}
	switch report.Publication.Result {
	case automotivev1alpha1.SeedPublished, automotivev1alpha1.SeedAlreadyPublished, automotivev1alpha1.SeedPrivate, automotivev1alpha1.SeedPublishFailed:
		status.Seed.Publication = report.Publication
	}
}
