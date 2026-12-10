// Package tasks provides embedded shell scripts for Tekton pipeline tasks.
package tasks

import (
	_ "embed"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
)

//go:embed scripts/common.sh
var commonScript string

//go:embed scripts/find_manifest.sh

// FindManifestScript contains the embedded shell script for finding build manifests.
var FindManifestScript string

//go:embed scripts/build_image.sh
var buildImageScript string

//go:embed scripts/hermeto.sh
var hermetoScript string

// BuildImageScript contains the embedded shell script for building images.
// It is the concatenation of common.sh and build_image.sh.
var BuildImageScript = ""

//go:embed scripts/artifact_helpers.sh
var artifactHelpersScript string

//go:embed scripts/push_artifact.sh
var pushArtifactScript string

// PushArtifactScript contains the embedded shell script for pushing artifacts.
var PushArtifactScript = ""

//go:embed scripts/push_artifact_s3.sh
var pushArtifactS3Script string

// PushArtifactS3Script contains the embedded shell script for pushing artifacts to S3.
var PushArtifactS3Script = ""

//go:embed scripts/build_builder.sh
var buildBuilderScript string

//go:embed scripts/builder_cache.sh
var builderCacheScript string

// BuildBuilderScript contains the embedded shell script for building the builder image.
var BuildBuilderScript = ""

//go:embed scripts/flash_image.sh
var flashImageScript string

// FlashImageScript contains the embedded shell script for flashing images via Jumpstarter.
var FlashImageScript = ""

func init() {
	ociVars := oci.Get().ShellVars()
	BuildImageScript = commonScript + "\n" + ociVars + "\n" + hermetoScript + "\n" + builderCacheScript + "\n" + buildImageScript
	BuildBuilderScript = commonScript + "\n" + builderCacheScript + "\n" + buildBuilderScript
	PushArtifactScript = commonScript + "\n" + ociVars + "\n" + artifactHelpersScript + "\n" + pushArtifactScript
	PushArtifactS3Script = commonScript + "\n" + ociVars + "\n" + artifactHelpersScript + "\n" + pushArtifactS3Script
	FlashImageScript = commonScript + "\n" + flashImageScript
	SealedOperationScript = commonScript + "\n" + ociVars + "\n" + sealedOperationScript
}

//go:embed scripts/sealed_operation.sh
var sealedOperationScript string

// SealedOperationScript contains the embedded script for AIB sealed operations.
// It is the concatenation of common.sh and sealed_operation.sh.
var SealedOperationScript string
