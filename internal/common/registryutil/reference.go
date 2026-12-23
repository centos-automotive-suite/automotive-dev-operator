package registryutil

import (
	"github.com/containers/image/v5/docker"
	"github.com/containers/image/v5/docker/reference"
	"github.com/containers/image/v5/types"
)

// ParseImageReference parses an OCI reference for containers/image. A
// reference can carry both a tag and a digest (repo:tag@sha256:...), which the
// docker transport rejects. The digest names the exact manifest, so the tag is
// dropped and the digest kept.
func ParseImageReference(ociRef string) (types.ImageReference, error) {
	named, err := reference.ParseNormalizedNamed(ociRef)
	if err != nil {
		return nil, err
	}
	if canonical, ok := named.(reference.Canonical); ok {
		named, err = reference.WithDigest(reference.TrimNamed(named), canonical.Digest())
		if err != nil {
			return nil, err
		}
	}
	return docker.NewReference(reference.TagNameOnly(named))
}
