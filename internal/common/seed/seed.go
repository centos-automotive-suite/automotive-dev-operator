// Package seed holds what the build controllers share about osbuild seeds:
// read-only osbuild stores of build roots, which builds publish to their
// namespace's aib-seed ImageStream and later builds start from.
package seed

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	imagev1 "github.com/openshift/api/image/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
// target and the manifest do not count: most builds that differ there still
// share the build root.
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

// Expired reports whether a tag that a build last published to at published is
// past ttl; a zero ttl disables expiry.
func Expired(published, now time.Time, ttl time.Duration) bool {
	return ttl > 0 && now.Sub(published) > ttl
}

// Repository is the aib-seed ImageStream's repository in the internal registry.
func Repository(namespace string) string {
	return tasks.DefaultInternalRegistryURL + "/" + namespace + "/" + tasks.SeedStreamName
}

// NewStream is the aib-seed ImageStream of a namespace.
func NewStream(namespace string) *imagev1.ImageStream {
	return &imagev1.ImageStream{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: tasks.SeedStreamName}}
}
