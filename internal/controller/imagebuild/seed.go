package imagebuild

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
)

// resolveSeed decides a build's seed. A build a seed applies to is offered
// the seed published for its tag, and publishes its build root to that tag
// if the seed lacks it. Other builds, every build while config turns the
// shared build cache off, and every build on a cluster without the
// ImageStream API have none (nil). A seed only makes a build faster, so one
// whose ImageStream cannot be read or created runs without it, and an event
// says why.
func (r *ImageBuildReconciler) resolveSeed(ctx context.Context, build *automotivev1alpha1.ImageBuild, config *automotivev1alpha1.OSBuildsConfig) *automotivev1alpha1.BuildSeedStatus {
	if !seed.Applies(&build.Spec) || !config.SharedBuildCacheEnabled() {
		return nil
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
	tag := seed.Tag(&build.Spec)
	published, err := seed.ListPublished(ctx, r.APIReader, build.Namespace, time.Now(), ttl)
	if stderrors.Is(err, seed.ErrNoImageStreams) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if image, ok := published[tag]; ok {
		return &automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: image, Result: automotivev1alpha1.SeedOffered}, nil
	}
	// The build will publish its tag's first seed, and build pods may push to
	// an ImageStream but not create one.
	if err := r.Create(ctx, seed.NewStream(build.Namespace)); err != nil && !errors.IsAlreadyExists(err) {
		return nil, fmt.Errorf("failed to create the %s ImageStream: %w", tasks.SeedStreamName, err)
	}
	return &automotivev1alpha1.BuildSeedStatus{Tag: tag, Result: automotivev1alpha1.SeedUnavailable}, nil
}

// seedMount is the seed image the build task mounts, or "" for none.
func seedMount(status *automotivev1alpha1.BuildSeedStatus) string {
	if status == nil || status.Result != automotivev1alpha1.SeedOffered {
		return ""
	}
	return status.Image
}

// seedParams pass the build's seed to the build task: the image it mounts,
// the tag it publishes to and the mirrors whose packages it may publish.
func seedParams(namespace string, status *automotivev1alpha1.BuildSeedStatus, repositories []string) []tektonv1.Param {
	publish, shared := "", ""
	if status != nil {
		publish = seed.Repository(namespace) + ":" + status.Tag
		shared = strings.Join(repositories, " ")
	}
	return []tektonv1.Param{
		stringParam("seed-ref", seedMount(status)),
		stringParam("seed-publish-ref", publish),
		stringParam("seed-repositories", shared),
	}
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

// seedReport is what the build step reports about the seed in build-timing.
type seedReport struct {
	Result  automotivev1alpha1.SeedResult `json:"result"`
	Message string                        `json:"message"`
}

// observeSeed records a build step's seed report on the seed the build was
// offered. A report the controller cannot read leaves the seed as offered.
func observeSeed(status *automotivev1alpha1.ImageBuildStatus, report *seedReport) {
	if report == nil || status.Seed == nil || status.Seed.Result != automotivev1alpha1.SeedOffered {
		return
	}
	switch report.Result {
	case automotivev1alpha1.SeedHit, automotivev1alpha1.SeedMiss, automotivev1alpha1.SeedRejected:
	default:
		return
	}
	status.Seed.Result = report.Result
	status.Seed.Message = seedMessage(report.Message)
}

// seedPublicationReport is what the build step reports in build-timing
// about publishing its build root.
type seedPublicationReport struct {
	Result  automotivev1alpha1.SeedPublicationResult `json:"result"`
	Image   string                                   `json:"image"`
	Message string                                   `json:"message"`
}

// observeSeedPublication records on a build's seed whether the build
// published its build root. A report the controller cannot read records
// nothing.
func observeSeedPublication(status *automotivev1alpha1.ImageBuildStatus, report *seedPublicationReport) {
	if report == nil || status.Seed == nil {
		return
	}
	publication := automotivev1alpha1.SeedPublication{Result: report.Result, Message: seedMessage(report.Message)}
	switch report.Result {
	case automotivev1alpha1.SeedPublished:
		if report.Image == "" {
			return
		}
		publication.Image = report.Image
	case automotivev1alpha1.SeedReused, automotivev1alpha1.SeedSuperseded, automotivev1alpha1.SeedPrivate, automotivev1alpha1.SeedPublishFailed:
	default:
		return
	}
	status.Seed.Publication = &publication
}

// seedMessage keeps a build's message within the status schema's 1024 bytes.
func seedMessage(message string) string {
	if len(message) > 1024 {
		return message[:1024]
	}
	return message
}
