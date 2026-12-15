// Package tasks provides embedded shell scripts for Tekton pipeline tasks.
package tasks

import (
	_ "embed"
	"path"

	corev1 "k8s.io/api/core/v1"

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

//go:embed scripts/seed_publish.py
var seedPublishScript string

// BuildImageScript contains the embedded shell script for building images.
// It is the concatenation of common.sh and build_image.sh.
var BuildImageScript = ""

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
	PushArtifactScript = commonScript + "\n" + ociVars + "\n" + pushArtifactScript
	PushArtifactS3Script = commonScript + "\n" + pushArtifactS3Script
	FlashImageScript = commonScript + "\n" + flashImageScript
	SealedOperationScript = commonScript + "\n" + ociVars + "\n" + sealedOperationScript
}

// TaskScriptsDir is the operator image's directory of step scripts. A Task
// whose steps run their scripts from it mounts the operator image as an image
// volume instead of carrying the scripts inline: Tekton writes all of a Task's
// inline scripts through one argument of its place-scripts init container,
// which Linux caps at 128 KiB.
const TaskScriptsDir = "/task-scripts"

// Files of TaskScriptsDir.
const (
	findManifestScriptFile = "find_manifest.sh"
	buildImageScriptFile   = "build_image.sh"
	seedPublishScriptFile  = "seed_publish.py"
)

// TaskScripts returns the files of TaskScriptsDir by name, composed from the
// same embedded sources as the Tasks that run them. The operator image build
// writes them with cmd/task-scripts.
func TaskScripts() map[string]string {
	return map[string]string{
		findManifestScriptFile: FindManifestScript,
		buildImageScriptFile:   BuildImageScript,
		seedPublishScriptFile:  seedPublishScript,
	}
}

const (
	scriptsVolumeName = "task-scripts"
	// scriptsMountPath is where steps that run TaskScripts mount the operator image.
	scriptsMountPath = "/ado-operator"
)

// scriptsVolume is the operator image, BuildConfig.ScriptsImage, as an image
// volume. Its pull policy is Kubernetes' default for the reference, as for the
// operator's own container: Always for :latest, IfNotPresent otherwise.
func scriptsVolume(buildConfig *BuildConfig) corev1.Volume {
	volume := corev1.Volume{
		Name:         scriptsVolumeName,
		VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{}},
	}
	if buildConfig != nil {
		volume.Image.Reference = buildConfig.ScriptsImage
	}
	return volume
}

func scriptsVolumeMount() corev1.VolumeMount {
	return corev1.VolumeMount{Name: scriptsVolumeName, MountPath: scriptsMountPath, ReadOnly: true}
}

// taskScriptsDirEnv gives a step that runs TaskScripts the directory they are
// in, so a script can run the others, such as its Python helpers.
func taskScriptsDirEnv() corev1.EnvVar {
	return corev1.EnvVar{Name: "TASK_SCRIPTS_DIR", Value: path.Join(scriptsMountPath, TaskScriptsDir)}
}

// runTaskScript is the inline script of a step that runs file of TaskScripts
// from scriptsVolumeMount. It names the interpreter, so the file needs neither
// an executable bit nor an exec mount.
func runTaskScript(interpreter, file string) string {
	return "#!/bin/sh\nexec " + interpreter + " " + path.Join(scriptsMountPath, TaskScriptsDir, file) + "\n"
}

// workspacePathEnv gives TaskScripts the paths of the Task's workspaces, which
// they cannot take as Tekton variables: Tekton substitutes those only in the
// Task, not in files the steps read.
func workspacePathEnv() []corev1.EnvVar {
	return []corev1.EnvVar{
		{Name: "WORKSPACE_PATH", Value: "$(workspaces." + workspaceNameShared + ".path)"},
		{Name: "MANIFEST_CONFIG_PATH", Value: "$(workspaces.manifest-config-workspace.path)"},
	}
}

//go:embed scripts/sealed_operation.sh
var sealedOperationScript string

// SealedOperationScript contains the embedded script for AIB sealed operations.
// It is the concatenation of common.sh and sealed_operation.sh.
var SealedOperationScript string
