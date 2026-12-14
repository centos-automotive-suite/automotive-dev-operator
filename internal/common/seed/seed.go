// Package seed holds what the build controllers share about osbuild seeds:
// read-only osbuild stores of build roots, which builds publish to their
// namespace's aib-seed ImageStream and later builds start from.
package seed

import (
	"context"
	"crypto/sha256"
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/cacheretention"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	imagev1 "github.com/openshift/api/image/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Applies reports whether a build starts from an empty osbuild store that a
// seed can fill: a package or bootc build without a workspace cache
// or restored sources. Secure and reproducible builds take no input their
// provenance does not record, and lockfile-only builds make no image.
func Applies(spec *automotivev1alpha1.ImageBuildSpec) bool {
	switch spec.GetMode() {
	case "package", "bootc":
		return spec.BuildCachePVC == "" && spec.RestoreSourcesRef == "" && !spec.SecureBuild && !spec.Reproducible && !spec.GetResolveOnly()
	default:
		return false
	}
}

// Tag names the seed for a build's distro, architecture, kind and AIB image,
// the inputs that decide osbuild's build root. bootc builds run another build
// root than package builds, so they have seeds of their own. The
// target and the manifest do not count: builds that differ there still share
// the build root and most sources.
func Tag(spec *automotivev1alpha1.ImageBuildSpec) string {
	distro := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, spec.GetDistro())
	kind := "traditional"
	if mode := spec.GetMode(); mode == "bootc" {
		kind = mode
	}
	sum := sha256.Sum256([]byte(spec.GetAIBImage()))
	return fmt.Sprintf("%s-%s-%s-%x", distro, controllerutils.NormalizeArchToK8s(spec.Architecture), kind, sum[:4])
}

// LastUsedAnnotation on the aib-seed ImageStream holds, as JSON, when each tag
// was last used. Builds expire and are deleted, so they cannot say it later.
const LastUsedAnnotation = "automotive.sdv.cloud.redhat.com/seed-last-used"

// Expired reports whether a tag last used at last is past ttl; a zero ttl
// disables expiry. Only expired tags are removed and only others are given to
// builds, so no tag goes while a build that was just given it starts.
func Expired(last, now time.Time, ttl time.Duration) bool {
	return ttl > 0 && now.Sub(last) > ttl
}

// Repository is the aib-seed ImageStream's repository in the internal registry.
func Repository(namespace string) string {
	return tasks.DefaultInternalRegistryURL + "/" + namespace + "/" + tasks.SeedStreamName
}

// NewStream is the aib-seed ImageStream of a namespace.
func NewStream(namespace string) *imagev1.ImageStream {
	return &imagev1.ImageStream{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: tasks.SeedStreamName}}
}

// ErrNoImageStreams means the cluster lacks the ImageStream API, which only
// OpenShift's registry provides, so it holds no seeds.
var ErrNoImageStreams = stderrors.New("the cluster has no ImageStream API")

// ListPublished reads the seed each tag of a namespace's aib-seed ImageStream
// names now, as a digest reference, without the tags that have expired. Read
// it with an uncached reader: the cached client would start a watch on every
// ImageStream.
func ListPublished(ctx context.Context, reader client.Reader, namespace string, now time.Time, ttl time.Duration) (map[string]string, error) {
	stream := &imagev1.ImageStream{}
	err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: tasks.SeedStreamName}, stream)
	switch {
	case meta.IsNoMatchError(err):
		return nil, ErrNoImageStreams
	case errors.IsNotFound(err):
		return map[string]string{}, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get the %s ImageStream: %w", tasks.SeedStreamName, err)
	}
	// The seedcache controller records what builds used; a tag it has not seen
	// yet starts its ttl when it does.
	lastUsed, _, err := cacheretention.LastUsed(stream, LastUsedAnnotation, stream.Status.Tags,
		func(string) time.Time { return now },
		func(imagev1.NamedTagEventList) time.Time { return time.Time{} })
	if err != nil {
		return nil, err
	}
	published := map[string]string{}
	for _, tag := range stream.Status.Tags {
		if len(tag.Items) > 0 && !Expired(lastUsed[tag.Tag], now, ttl) {
			published[tag.Tag] = Repository(namespace) + "@" + tag.Items[0].Image
		}
	}
	return published, nil
}
