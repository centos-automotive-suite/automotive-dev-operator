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
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	imagev1 "github.com/openshift/api/image/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Applies reports whether a build starts from an empty osbuild store that a
// seed can fill: a package or bootc build without a workspace cache
// or restored sources. Secure and reproducible builds take no input their
// provenance does not record.
func Applies(spec *automotivev1alpha1.ImageBuildSpec) bool {
	switch spec.GetMode() {
	case "package", "bootc":
		return spec.BuildCachePVC == "" && spec.RestoreSourcesRef == "" && !spec.SecureBuild && !spec.Reproducible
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

// Repository is the aib-seed ImageStream's repository in the internal registry.
func Repository(namespace string) string {
	return tasks.DefaultInternalRegistryURL + "/" + namespace + "/" + tasks.SeedStreamName
}

// NewStream is the aib-seed ImageStream of a namespace.
func NewStream(namespace string) *unstructured.Unstructured {
	stream := &unstructured.Unstructured{}
	stream.SetGroupVersionKind(imagev1.GroupVersion.WithKind("ImageStream"))
	stream.SetNamespace(namespace)
	stream.SetName(tasks.SeedStreamName)
	return stream
}

// Published is the seed a tag currently names.
type Published struct {
	// Image is the seed's digest reference.
	Image string
	// Created is when the tag was pushed.
	Created time.Time
}

// ErrNoImageStreams means the cluster lacks the ImageStream API, which only
// OpenShift's registry provides, so it holds no seeds.
var ErrNoImageStreams = stderrors.New("the cluster has no ImageStream API")

// ListPublished reads the seeds published in a namespace by tag.
func ListPublished(ctx context.Context, reader client.Reader, namespace string) (map[string]Published, error) {
	found := NewStream("")
	err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: tasks.SeedStreamName}, found)
	switch {
	case meta.IsNoMatchError(err):
		return nil, ErrNoImageStreams
	case errors.IsNotFound(err):
		return map[string]Published{}, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get the %s ImageStream: %w", tasks.SeedStreamName, err)
	}
	var stream imagev1.ImageStream
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(found.Object, &stream); err != nil {
		return nil, fmt.Errorf("failed to read the %s ImageStream: %w", tasks.SeedStreamName, err)
	}
	published := map[string]Published{}
	for _, tag := range stream.Status.Tags {
		if len(tag.Items) > 0 {
			published[tag.Tag] = Published{Image: Repository(namespace) + "@" + tag.Items[0].Image, Created: tag.Items[0].Created.Time}
		}
	}
	return published, nil
}
