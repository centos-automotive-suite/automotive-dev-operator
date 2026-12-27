package tasks

import (
	_ "embed" // Required for go:embed directives
	"fmt"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// BuildConfig defines configuration options for build operations
// This is an internal type used for task generation
type BuildConfig struct {
	UseMemoryVolumes            bool
	MemoryVolumeSize            string
	PVCSize                     string
	RuntimeClassName            string
	AutomotiveImageBuilderImage string
	YQHelperImage               string
	HermetoImage                string
	HermetoPrefetch             bool
	GitCloneImage               string
	BuildTimeoutMinutes         int32
	FlashTimeoutMinutes         int32
	DefaultLeaseDuration        string
	TrustedCABundleKind         string
	TrustedCABundleName         string
	UsePVCScratchVolumes        bool
	TaskResolver                string // TaskResolverCluster (default) or TaskResolverBundle
	TaskBundleRef               string // OCI bundle ref when TaskResolver is TaskResolverBundle
	UseOCIVolumes               bool
	OrasImage                   string
	// ScriptsImage is the operator image, whose TaskScriptsDir holds the step
	// scripts of the Tasks that run them from an image volume.
	ScriptsImage string
}

const (
	// TaskResolverCluster resolves tasks from the cluster-installed resources.
	TaskResolverCluster = "cluster"
	// TaskResolverBundle resolves tasks from a signed Tekton Bundle OCI image.
	TaskResolverBundle = "bundle"
	// TektonResolverBundles is the Tekton-internal resolver name for OCI bundles.
	TektonResolverBundles = "bundles"
)

func resolveOnlyParamSpec() tektonv1.ParamSpec {
	return tektonv1.ParamSpec{
		Name:        "resolve-only",
		Type:        tektonv1.ParamTypeString,
		Description: "Generate a dependency lockfile without assembling an image",
		Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "false"},
	}
}

func hermetoPrefetchParamSpec(config *BuildConfig) tektonv1.ParamSpec {
	return tektonv1.ParamSpec{
		Name:        "hermeto-prefetch",
		Type:        tektonv1.ParamTypeString,
		Description: "Opt into experimental Hermeto RPM prefetch and RPM-only build network isolation",
		Default: &tektonv1.ParamValue{
			Type:      tektonv1.ParamTypeString,
			StringVal: fmt.Sprintf("%t", config != nil && config.HermetoPrefetch),
		},
	}
}

func ociRepoImageParamSpec() tektonv1.ParamSpec {
	return tektonv1.ParamSpec{
		Name:        "oci-repo-image",
		Type:        tektonv1.ParamTypeString,
		Description: "OCI RPM repository image reference for SBOM provenance",
		Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: ""},
	}
}

func traceIDParamSpec() tektonv1.ParamSpec {
	return tektonv1.ParamSpec{
		Name:        "trace-id",
		Type:        tektonv1.ParamTypeString,
		Description: "Trace ID for cross-pod log correlation",
		Default: &tektonv1.ParamValue{
			Type:      tektonv1.ParamTypeString,
			StringVal: "",
		},
	}
}

func traceIDEnvVar() corev1.EnvVar {
	return corev1.EnvVar{
		Name:  "ADO_TRACE_ID",
		Value: "$(params.trace-id)",
	}
}

func taskParamEnvVar(name, param string) corev1.EnvVar {
	return corev1.EnvVar{
		Name:  name,
		Value: "$(params." + param + ")",
	}
}

func traceIDPipelineParam() tektonv1.Param {
	return tektonv1.Param{
		Name: "trace-id",
		Value: tektonv1.ParamValue{
			Type:      tektonv1.ParamTypeString,
			StringVal: "$(params.trace-id)",
		},
	}
}

func pipelinePassthroughParams(names ...string) []tektonv1.Param {
	params := make([]tektonv1.Param, len(names))
	for i, name := range names {
		params[i] = tektonv1.Param{
			Name: name,
			Value: tektonv1.ParamValue{
				Type:      tektonv1.ParamTypeString,
				StringVal: "$(params." + name + ")",
			},
		}
	}
	return params
}

// buildTaskRef constructs a TaskRef that uses either the cluster resolver or the
// bundles resolver, depending on BuildConfig.TaskResolver.
func buildTaskRef(taskName, namespace string, buildConfig *BuildConfig) *tektonv1.TaskRef {
	if buildConfig != nil && buildConfig.TaskResolver == TaskResolverBundle && buildConfig.TaskBundleRef != "" {
		return &tektonv1.TaskRef{
			ResolverRef: tektonv1.ResolverRef{
				Resolver: TektonResolverBundles,
				Params: []tektonv1.Param{
					{
						Name:  "bundle",
						Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: buildConfig.TaskBundleRef},
					},
					{
						Name:  "name",
						Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: taskName},
					},
					{
						Name:  "kind",
						Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "task"},
					},
				},
			},
		}
	}
	return &tektonv1.TaskRef{
		ResolverRef: tektonv1.ResolverRef{
			Resolver: TaskResolverCluster,
			Params: []tektonv1.Param{
				{
					Name:  "kind",
					Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "task"},
				},
				{
					Name:  "name",
					Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: taskName},
				},
				{
					Name:  "namespace",
					Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: namespace},
				},
			},
		},
	}
}

// getAutomotiveImageBuilderImage returns the AIB image from config or the default constant
func (c *BuildConfig) getAutomotiveImageBuilderImage() string {
	if c != nil && c.AutomotiveImageBuilderImage != "" {
		return c.AutomotiveImageBuilderImage
	}
	return automotivev1alpha1.DefaultAutomotiveImageBuilderImage
}

// getYQHelperImage returns the yq helper image from config or the default constant
func (c *BuildConfig) getYQHelperImage() string {
	if c != nil && c.YQHelperImage != "" {
		return c.YQHelperImage
	}
	return automotivev1alpha1.DefaultYQHelperImage
}

func (c *BuildConfig) getHermetoImage() string {
	if c != nil && c.HermetoImage != "" {
		return c.HermetoImage
	}
	return automotivev1alpha1.DefaultHermetoImage
}

// getBuildTimeoutMinutes returns the build timeout from config or the default
func (c *BuildConfig) getBuildTimeoutMinutes() int32 {
	if c != nil && c.BuildTimeoutMinutes > 0 {
		return c.BuildTimeoutMinutes
	}
	return automotivev1alpha1.DefaultBuildTimeoutMinutes
}

// getFlashTimeoutMinutes returns the flash timeout from config or the default
func (c *BuildConfig) getFlashTimeoutMinutes() int32 {
	if c != nil && c.FlashTimeoutMinutes > 0 {
		return c.FlashTimeoutMinutes
	}
	return automotivev1alpha1.DefaultFlashTimeoutMinutes
}

// getDefaultLeaseDuration returns the default lease duration from config or the default
func (c *BuildConfig) getDefaultLeaseDuration() string {
	if c != nil && c.DefaultLeaseDuration != "" {
		return c.DefaultLeaseDuration
	}
	return automotivev1alpha1.DefaultFlashLeaseDuration
}

// DefaultInternalRegistryURL is the standard in-cluster URL for the OpenShift internal image registry.
const DefaultInternalRegistryURL = "image-registry.openshift-image-registry.svc:5000"

// BuilderCacheStreamName is the ImageStream build pods push cached builder
// images to (build_builder.sh, build_image.sh); the builder cache controller prunes it.
const BuilderCacheStreamName = "aib-build"

// volumeNameContainerStorage is the common volume name for container storage across tasks.
const volumeNameContainerStorage = "container-storage"

// workspaceNameShared is the Tekton workspace name for the shared PVC workspace.
const workspaceNameShared = "shared-workspace"

// workspaceVolumeRef is the Tekton variable reference for the shared workspace volume name.
// Tekton resolves this at runtime to the actual volume name in the pod spec.
const workspaceVolumeRef = "$(workspaces." + workspaceNameShared + ".volume)"

const (
	ociVolumeNameOras = "oras-tools"
	// OCIToolsMountBase is the root mount path for OCI tool volumes in task containers.
	OCIToolsMountBase = "/oci-tools"
	ociMountPathOras  = OCIToolsMountBase + "/oras"
)

const (
	// OCIRepoVolumeName is the volume name for the OCI RPM repo volume.
	OCIRepoVolumeName = "oci-repo"
	// OCIRepoMountPath is the mount path for the OCI RPM repo volume.
	OCIRepoMountPath = "/extra-repos/oci-repo"
	// PipelineTaskBuildImage is the pipeline task name for the build step.
	PipelineTaskBuildImage = "build-image"

	// VolumeNameBuildCache is the build step's cache volume. The Task only
	// mounts it: the PipelineRun gives the volume to the build task alone,
	// backed by the workspace's build-cache PVC or an emptyDir.
	VolumeNameBuildCache = "build-cache"
	// BuildCacheMountPath is where the build step sees its cache volume.
	BuildCacheMountPath = "/var/cache/ado"
	// VolumeNameSeed is the build step's read-only seed volume. Like the
	// cache, the PipelineRun gives it to the build task alone: an image
	// volume holding the seed, or an emptyDir when the build has none.
	VolumeNameSeed = "seed"
	// SeedMountPath is where the build step sees the seed.
	SeedMountPath = "/var/cache/ado-seed"
	// SeedStreamName is the ImageStream builds publish seeds to, one tag per
	// distro, architecture, kind of build and AIB image.
	SeedStreamName = "aib-seed"
)

// DefaultTrustedCABundleConfigMap is the default ConfigMap name for trusted CA bundles.
// Exported so the controller can detect divergence when using bundle-resolved tasks.
const DefaultTrustedCABundleConfigMap = "rhivos-ca-bundle"

// FlashWorkspaceLeaseParam is the flash task's parameter carrying the lease of
// the build's workspace, which the task reuses while it fits the target.
const FlashWorkspaceLeaseParam = "workspace-lease-name"

func trustedCABundleVolumeSource(buildConfig *BuildConfig) corev1.VolumeSource {
	kind := "ConfigMap"
	name := DefaultTrustedCABundleConfigMap
	optional := true
	if buildConfig != nil {
		// Explicit trusted CA configuration should fail fast when missing.
		if buildConfig.TrustedCABundleKind != "" || buildConfig.TrustedCABundleName != "" {
			optional = false
		}
		if buildConfig.TrustedCABundleKind != "" {
			kind = buildConfig.TrustedCABundleKind
		}
		if buildConfig.TrustedCABundleName != "" {
			name = buildConfig.TrustedCABundleName
		}
	}

	if strings.EqualFold(kind, "Secret") {
		return corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName: name,
				Optional:   new(optional),
			},
		}
	}

	return corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{
				Name: name,
			},
			Optional: new(optional),
		},
	}
}

// GeneratePushArtifactRegistryTask creates a Tekton Task for pushing artifacts to a registry
func GeneratePushArtifactRegistryTask(namespace string, buildConfig *BuildConfig) *tektonv1.Task {
	task := &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Task",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "push-artifact-registry",
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: tektonv1.TaskSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name:        "distro",
					Type:        tektonv1.ParamTypeString,
					Description: "Distribution to build",
				},
				{
					Name:        "target",
					Type:        tektonv1.ParamTypeString,
					Description: "Build target",
				},
				{
					Name:        "arch",
					Type:        tektonv1.ParamTypeString,
					Description: "Target architecture",
				},
				{
					Name:        "export-format",
					Type:        tektonv1.ParamTypeString,
					Description: "Export format for the build",
				},
				{
					Name:        "repository-url",
					Type:        tektonv1.ParamTypeString,
					Description: "URL of the artifact registry",
				},
				{
					Name:        "secret-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Name of the secret containing registry credentials",
				},
				{
					Name:        "artifact-filename",
					Type:        tektonv1.ParamTypeString,
					Description: "Filename of the artifact to push",
				},
				{
					Name:        "builder-image",
					Type:        tektonv1.ParamTypeString,
					Description: "The builder image used for the build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "aib-version",
					Type:        tektonv1.ParamTypeString,
					Description: "The AIB version used for the build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "automotive-image-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "The AIB container image with pinned digest",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "aib-command",
					Type:        tektonv1.ParamTypeString,
					Description: "The exact AIB command used to build the image",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "expected-artifact-digest",
					Type:        tektonv1.ParamTypeString,
					Description: "Expected SHA-256 digest of the artifact(s) from the build task, for integrity verification",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "secure-build",
					Type:        tektonv1.ParamTypeString,
					Description: "When true, attestation failures (e.g. oras attach) are fatal instead of best-effort",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "insecure-registry",
					Type:        tektonv1.ParamTypeString,
					Description: "Use insecure (skip TLS verify) for registry operations (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "reproducible",
					Type:        tektonv1.ParamTypeString,
					Description: "Attach RPMs, AIB manifest, and lockfile as OCI referrers for reproducibility (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "task-bundle-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Digest-pinned Tekton Bundle reference used for this build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "custom-defines",
					Type:        tektonv1.ParamTypeString,
					Description: "Newline-separated custom build definitions (key=value pairs)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "aib-extra-args",
					Type:        tektonv1.ParamTypeString,
					Description: "Newline-separated extra arguments passed to AIB",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "yq-helper-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Container image for yq helper steps",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getYQHelperImage(),
					},
				},
				traceIDParamSpec(),
			},
			Results: []tektonv1.TaskResult{
				{
					Name:        "IMAGE_URL",
					Description: "Pushed disk artifact OCI URL (Tekton Chains type hint)",
				},
				{
					Name:        "IMAGE_DIGEST",
					Description: "Pushed disk artifact OCI digest (Tekton Chains type hint)",
				},
			},
			Workspaces: []tektonv1.WorkspaceDeclaration{
				{
					Name:        workspaceNameShared,
					Description: "Workspace containing the build artifacts",
					MountPath:   "/workspace/shared",
				},
			},
			Steps: []tektonv1.Step{
				{
					Name:  "push-artifact",
					Image: "$(params.yq-helper-image)",
					Env: []corev1.EnvVar{
						{
							Name:  "DOCKER_CONFIG",
							Value: "/docker-config",
						},
						traceIDEnvVar(),
					},
					Script:     PushArtifactScript,
					WorkingDir: "/workspace/shared",
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "docker-config",
							MountPath: "/docker-config/config.json",
							SubPath:   ".dockerconfigjson",
						},
						{
							Name:      "custom-ca",
							MountPath: "/etc/pki/ca-trust/custom",
							ReadOnly:  true,
						},
						{
							Name:      "target-defaults",
							MountPath: "/etc/target-defaults",
							ReadOnly:  true,
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "docker-config",
					VolumeSource: corev1.VolumeSource{
						Secret: &corev1.SecretVolumeSource{
							SecretName: "$(params.secret-ref)",
						},
					},
				},
				{
					Name: "target-defaults",
					VolumeSource: corev1.VolumeSource{
						ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{
								Name: "aib-target-defaults",
							},
							Optional: new(true),
						},
					},
				},
				{
					Name:         "custom-ca",
					VolumeSource: trustedCABundleVolumeSource(buildConfig),
				},
			},
		},
	}

	applyOCIVolumeMounts(task, buildConfig)

	return task
}

// GeneratePushArtifactS3Task creates a Tekton Task for pushing artifacts to S3-compatible storage
func GeneratePushArtifactS3Task(namespace string, buildConfig *BuildConfig) *tektonv1.Task {
	return &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Task",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "push-artifact-s3",
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: tektonv1.TaskSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name:        "yq-helper-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Container image with yq and other utilities",
				},
				{
					Name:        "trace-id",
					Type:        tektonv1.ParamTypeString,
					Description: "Trace ID for distributed tracing",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-bucket",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 bucket name",
				},
				{
					Name:        "s3-prefix",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 key prefix (path within bucket)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-endpoint",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 endpoint URL (optional, for MinIO/Ceph)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-region",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 region",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "us-east-1",
					},
				},
				{
					Name:        "s3-insecure-skip-tls-verify",
					Type:        tektonv1.ParamTypeString,
					Description: "Skip TLS certificate verification for the S3 endpoint (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "artifact-filename",
					Type:        tektonv1.ParamTypeString,
					Description: "Filename of the artifact to push",
				},
			},
			Results: []tektonv1.TaskResult{
				{
					Name:        "S3_URL",
					Description: "S3 URL where artifact was uploaded",
				},
			},
			Workspaces: []tektonv1.WorkspaceDeclaration{
				{
					Name:        workspaceNameShared,
					Description: "Workspace containing the build artifacts",
					MountPath:   "/workspace/shared",
				},
				{
					Name:        "s3-auth",
					Description: "Workspace containing S3 credentials (optional)",
					Optional:    true,
					MountPath:   "/workspace/s3-auth",
				},
			},
			Steps: []tektonv1.Step{
				{
					Name:  "push-to-s3",
					Image: "$(params.yq-helper-image)",
					Env: []corev1.EnvVar{
						traceIDEnvVar(),
						{Name: "S3_BUCKET", Value: "$(params.s3-bucket)"},
						{Name: "S3_PREFIX", Value: "$(params.s3-prefix)"},
						{Name: "S3_ENDPOINT", Value: "$(params.s3-endpoint)"},
						{Name: "S3_REGION", Value: "$(params.s3-region)"},
						{Name: "S3_INSECURE", Value: "$(params.s3-insecure-skip-tls-verify)"},
						{Name: "ARTIFACT_FILE", Value: "$(params.artifact-filename)"},
					},
					Script:     PushArtifactS3Script,
					WorkingDir: "/workspace/shared",
					SecurityContext: &corev1.SecurityContext{
						RunAsUser:  new(int64(0)), // Run as root to access files created by build task
						RunAsGroup: new(int64(0)),
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "custom-ca",
							MountPath: "/etc/pki/ca-trust/custom",
							ReadOnly:  true,
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name:         "custom-ca",
					VolumeSource: trustedCABundleVolumeSource(buildConfig),
				},
			},
		},
	}
}

// GenerateBuildAutomotiveImageTask creates a Tekton Task for building automotive images
func GenerateBuildAutomotiveImageTask(namespace string, buildConfig *BuildConfig, envSecretRef string) *tektonv1.Task {
	task := &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Task",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "build-automotive-image",
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: tektonv1.TaskSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name:        "target-architecture",
					Type:        tektonv1.ParamTypeString,
					Description: "Target architecture for the build",
				},
				{
					Name:        "distro",
					Type:        tektonv1.ParamTypeString,
					Description: "Distribution to build",
				},
				{
					Name:        "target",
					Type:        tektonv1.ParamTypeString,
					Description: "Build target",
				},
				{
					Name:        "mode",
					Type:        tektonv1.ParamTypeString,
					Description: "Build mode",
				},
				{
					Name:        "export-format",
					Type:        tektonv1.ParamTypeString,
					Description: "Export format for the build",
				},
				{
					Name:        "compression",
					Type:        tektonv1.ParamTypeString,
					Description: "Compression algorithm for artifacts (gzip, xz)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "gzip",
					},
				},
				{
					Name:        "artifact-name",
					Type:        tektonv1.ParamTypeString,
					Description: "Base file name of the disk artifact (empty: <distro>-<target>)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "automotive-image-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "automotive-image-builder container image to use",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getAutomotiveImageBuilderImage(),
					},
				},
				{
					Name:        "container-push",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry URL to push bootc container to",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "build-disk-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Whether to build disk image from bootc container (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "export-oci",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry URL to push disk as OCI artifact",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "builder-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Builder container image for disk builds",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "cluster-registry-route",
					Type:        tektonv1.ParamTypeString,
					Description: "External route for cluster image registry (for builder image lookup)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "container-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Container reference for disk mode (aib to-disk-image)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "builder-cache-policy",
					Type:        tektonv1.ParamTypeString,
					Description: "Builder freshness policy: validate resolved inputs online or reuse a cached digest; forced rebuilds take precedence",
					Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "validate"},
				},
				{
					Name:        "rebuild-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "Force rebuild of the bootc builder image (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "use-persistent-cache",
					Type:        tektonv1.ParamTypeString,
					Description: "Keep osbuild's store on the build-cache volume, which the workspace's PVC backs (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "reproducible",
					Type:        tektonv1.ParamTypeString,
					Description: "Save RPMs, manifest, and lockfile as OCI referrers for reproducibility (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "restore-sources-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "OCI image ref whose sources archive referrer will be restored before build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Digest reference of the shared osbuild seed mounted at the seed volume, or empty for none",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-publish-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry reference this build publishes its build root to as a seed, or empty for none",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-repositories",
					Type:        tektonv1.ParamTypeString,
					Description: "Mirrors, separated by spaces, whose packages count as the distro's when the build publishes its seed",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-ttl",
					Type:        tektonv1.ParamTypeString,
					Description: "Seconds a seed's tag lasts after the last build published to it, or 0 for ever",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "0",
					},
				},
				{
					Name:        "yq-helper-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Container image for yq helper steps",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getYQHelperImage(),
					},
				},
				hermetoPrefetchParamSpec(buildConfig),
				ociRepoImageParamSpec(),
				{
					Name:        "secure-build",
					Type:        tektonv1.ParamTypeString,
					Description: "Require locked, verified dependencies without fallback",
					Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "false"},
				},
				resolveOnlyParamSpec(),
				{
					Name:        "hermeto-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Hermeto image used to fetch and verify locked RPMs",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getHermetoImage(),
					},
				},
				{
					Name:        "insecure-registry",
					Type:        tektonv1.ParamTypeString,
					Description: "Use insecure (skip TLS verify) for registry operations (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				traceIDParamSpec(),
			},
			Results: []tektonv1.TaskResult{
				{
					Name:        "manifest-file-path",
					Description: "Path to the manifest file used for building",
				},
				{
					Name:        "artifact-filename",
					Description: "artifact filename placed in the shared workspace",
				},
				{
					Name:        "builder-image",
					Description: "The builder image used for the build",
				},
				{
					Name:        "aib-version",
					Description: "The AIB version used for the build",
				},
				{
					Name:        "automotive-image-builder",
					Description: "The AIB container image with pinned digest",
				},
				{
					Name:        "aib-command",
					Description: "The exact AIB command used to build the image",
				},
				{
					Name:        "build-timing",
					Description: "JSON timing breakdown of build phases in seconds",
				},
				{
					Name:        "IMAGE_URL",
					Description: "Pushed bootc container image URL (Tekton Chains type hint)",
				},
				{
					Name:        "IMAGE_DIGEST",
					Description: "Pushed bootc container image digest (Tekton Chains type hint)",
				},
				{
					Name:        "CHAINS-GIT_URL",
					Description: "Git source URL for Tekton Chains provenance",
				},
				{
					Name:        "CHAINS-GIT_COMMIT",
					Description: "Resolved Git source commit for Tekton Chains provenance",
				},
				{
					Name:        "ARTIFACT_INTEGRITY_DIGEST",
					Description: "SHA-256 digest of disk artifact(s) for cross-task integrity verification",
				},
			},
			Workspaces: []tektonv1.WorkspaceDeclaration{
				{
					Name:        workspaceNameShared,
					Description: "Workspace for sharing data between steps",
					MountPath:   "/workspace/shared",
				},
				{
					Name:        "manifest-config-workspace",
					Description: "Workspace for manifest configuration",
					MountPath:   "/workspace/manifest-config",
				},
				{
					Name:        "registry-auth",
					Description: "Optional: Secret containing registry credentials",
					MountPath:   "/workspace/registry-auth",
					Optional:    true,
				},
			},
			Steps: []tektonv1.Step{
				{
					Name:   "find-manifest-file",
					Image:  "$(params.yq-helper-image)",
					Script: runTaskScript("sh", findManifestScriptFile),
					Env:    workspacePathEnv(),
					SecurityContext: &corev1.SecurityContext{
						RunAsUser:  new(int64(0)), // Git checkout may be owned by the clone image's UID.
						RunAsGroup: new(int64(0)),
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "manifest-work",
							MountPath: "/manifest-work",
						},
						scriptsVolumeMount(),
					},
				},
				{
					Name:  PipelineTaskBuildImage,
					Image: "$(params.automotive-image-builder)",
					SecurityContext: &corev1.SecurityContext{
						Privileged: new(true),
						SELinuxOptions: &corev1.SELinuxOptions{
							Type: "unconfined_t",
						},
						Capabilities: &corev1.Capabilities{
							Add: []corev1.Capability{},
						},
					},
					Script:  runTaskScript("bash", buildImageScriptFile),
					EnvFrom: buildEnvFrom(envSecretRef),
					Env: append(workspacePathEnv(),
						taskParamEnvVar("TARGET_ARCH", "target-architecture"),
						taskParamEnvVar("DISTRO", "distro"),
						taskParamEnvVar("TARGET", "target"),
						taskParamEnvVar("BUILD_MODE", "mode"),
						taskParamEnvVar("EXPORT_FORMAT", "export-format"),
						taskParamEnvVar("COMPRESSION", "compression"),
						taskParamEnvVar("ARTIFACT_NAME", "artifact-name"),
						taskParamEnvVar("AIB_IMAGE_REF", "automotive-image-builder"),
						taskParamEnvVar("CONTAINER_PUSH", "container-push"),
						taskParamEnvVar("BUILD_DISK_IMAGE", "build-disk-image"),
						taskParamEnvVar("BUILDER_IMAGE", "builder-image"),
						taskParamEnvVar("CLUSTER_REGISTRY_ROUTE", "cluster-registry-route"),
						taskParamEnvVar("CONTAINER_REF", "container-ref"),
						taskParamEnvVar("REBUILD_BUILDER", "rebuild-builder"),
						taskParamEnvVar("BUILDER_CACHE_POLICY", "builder-cache-policy"),
						taskParamEnvVar("USE_PERSISTENT_CACHE", "use-persistent-cache"),
						corev1.EnvVar{Name: "CACHE_PATH", Value: BuildCacheMountPath},
						taskParamEnvVar("REPRODUCIBLE", "reproducible"),
						taskParamEnvVar("SECURE_BUILD", "secure-build"),
						taskParamEnvVar("RESTORE_SOURCES_REF", "restore-sources-ref"),
						taskParamEnvVar("SEED_REF", "seed-ref"),
						taskParamEnvVar("SEED_PUBLISH_REF", "seed-publish-ref"),
						taskParamEnvVar("SEED_REPOSITORIES", "seed-repositories"),
						taskParamEnvVar("SEED_TTL", "seed-ttl"),
						corev1.EnvVar{Name: "SEED_PATH", Value: SeedMountPath},
						taskScriptsDirEnv(),
						taskParamEnvVar("HERMETO_IMAGE", "hermeto-image"),
						taskParamEnvVar("OCI_REPO_IMAGE", "oci-repo-image"),
						taskParamEnvVar("HERMETO_PREFETCH", "hermeto-prefetch"),
						taskParamEnvVar("RESOLVE_ONLY", "resolve-only"),
						taskParamEnvVar("INSECURE_REGISTRY", "insecure-registry"),
						corev1.EnvVar{
							Name:  "USE_MEMORY_VOLUMES",
							Value: fmt.Sprintf("%t", buildConfig != nil && buildConfig.UseMemoryVolumes),
						},
						traceIDEnvVar(),
					),
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "build-dir",
							MountPath: "/_build",
						},
						{
							Name:      "output-dir",
							MountPath: "/output",
						},
						{
							Name:      "run-dir",
							MountPath: "/run/osbuild",
						},
						{
							Name:      "dev",
							MountPath: "/dev",
						},
						{
							Name:      "manifest-work",
							MountPath: "/manifest-work",
						},
						{
							Name:      volumeNameContainerStorage,
							MountPath: "/var/lib/containers/storage",
						},
						{
							Name:      "custom-ca",
							MountPath: "/etc/pki/ca-trust/custom",
							ReadOnly:  true,
						},
						{
							Name:      "sysfs",
							MountPath: "/sys",
						},
						{
							Name:      VolumeNameBuildCache,
							MountPath: BuildCacheMountPath,
						},
						{
							Name:      VolumeNameSeed,
							MountPath: SeedMountPath,
							ReadOnly:  true,
						},
						scriptsVolumeMount(),
					},
				},
			},
			Volumes: []corev1.Volume{
				scriptsVolume(buildConfig),
				{
					Name: "manifest-work",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "build-dir",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "output-dir",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "run-dir",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: volumeNameContainerStorage,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "dev",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: "/dev",
						},
					},
				},
				{
					Name:         "custom-ca",
					VolumeSource: trustedCABundleVolumeSource(buildConfig),
				},
				{
					Name: "sysfs",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: "/sys",
						},
					},
				},
			},
		},
	}

	// Add read-only VolumeMount for OCI repo volume to the build-image step.
	// The actual Volume definition is provided at PipelineRun time via PodTemplate.
	for i := range task.Spec.Steps {
		if task.Spec.Steps[i].Name == PipelineTaskBuildImage {
			task.Spec.Steps[i].VolumeMounts = append(task.Spec.Steps[i].VolumeMounts, corev1.VolumeMount{
				Name:      OCIRepoVolumeName,
				MountPath: OCIRepoMountPath,
				ReadOnly:  true,
			})
			break
		}
	}

	if buildConfig != nil && buildConfig.UseMemoryVolumes {
		for i := range task.Spec.Volumes {
			vol := &task.Spec.Volumes[i]

			isContainerStorage := vol.Name == volumeNameContainerStorage
			isScratch := vol.Name == "build-dir" || vol.Name == "run-dir" || vol.Name == "output-dir"

			// When PVC scratch is on, only container-storage remains as emptyDir;
			// the other scratch volumes get redirected to the workspace PVC below.
			if isContainerStorage || (!buildConfig.UsePVCScratchVolumes && isScratch) {
				vol.EmptyDir = &corev1.EmptyDirVolumeSource{
					Medium: corev1.StorageMediumMemory,
				}

				if buildConfig.MemoryVolumeSize != "" {
					sizeLimit := resource.MustParse(buildConfig.MemoryVolumeSize)
					vol.EmptyDir.SizeLimit = &sizeLimit
				}
			}
		}
	}

	if buildConfig != nil && buildConfig.UsePVCScratchVolumes {
		// Redirect scratch directory volume mounts to use subPaths of the
		// shared-workspace PVC instead of node-local emptyDir volumes.
		// container-storage is excluded because the overlay storage driver
		// requires a filesystem that supports overlayfs (tmpfs/node disk).
		//
		// We rewrite volumeMounts to reference the workspace volume (which Tekton
		// names based on the workspace declaration) with subPaths, keeping the
		// same mount paths so scripts don't need changes.
		pvcScratchRedirects := map[string]string{
			"build-dir":  "scratch-build",
			"output-dir": "scratch-output",
			"run-dir":    "scratch-run",
		}

		for i := range task.Spec.Steps {
			step := &task.Spec.Steps[i]
			for j := range step.VolumeMounts {
				vm := &step.VolumeMounts[j]
				if subPath, ok := pvcScratchRedirects[vm.Name]; ok {
					// Rewrite to use the workspace volume with a subPath
					vm.Name = workspaceVolumeRef
					vm.SubPath = subPath
				}
			}
		}

		// Remove the now-unused emptyDir volume definitions
		var filtered []corev1.Volume
		for _, vol := range task.Spec.Volumes {
			if _, ok := pvcScratchRedirects[vol.Name]; !ok {
				filtered = append(filtered, vol)
			}
		}
		task.Spec.Volumes = filtered
	}

	applyOCIVolumeMounts(task, buildConfig)

	return task
}

// applyOCIVolumeMounts conditionally adds OCI volume mounts to task steps when
// the OCIVolumes feature gate is enabled. The actual volume definition must be
// placed in the PipelineRun/TaskRun podTemplate (not the Task spec) because
// Tekton's Task CRD schema prunes the corev1.ImageVolumeSource field, while
// podTemplate has PreserveUnknownFields and passes it through to the pod.
func applyOCIVolumeMounts(task *tektonv1.Task, buildConfig *BuildConfig) {
	if buildConfig == nil || !buildConfig.UseOCIVolumes || buildConfig.OrasImage == "" {
		return
	}

	for i := range task.Spec.Steps {
		step := &task.Spec.Steps[i]
		step.VolumeMounts = append(step.VolumeMounts, corev1.VolumeMount{
			Name:      ociVolumeNameOras,
			MountPath: ociMountPathOras,
			ReadOnly:  true,
		})
	}
}

// OCIVolumes returns the OCI image volumes to inject via podTemplate. Returns
// nil when OCI volumes are disabled. The caller must add these to the
// PipelineRun or TaskRun podTemplate.Volumes.
// Requires the Kubernetes ImageVolume feature gate on the cluster (beta in 1.33+,
// GA in OpenShift 4.20) and a compatible container runtime (CRI-O >= 1.31).
func OCIVolumes(buildConfig *BuildConfig) []corev1.Volume {
	if buildConfig == nil || !buildConfig.UseOCIVolumes || buildConfig.OrasImage == "" {
		return nil
	}

	return []corev1.Volume{
		{
			Name: ociVolumeNameOras,
			VolumeSource: corev1.VolumeSource{
				Image: &corev1.ImageVolumeSource{
					Reference:  buildConfig.OrasImage,
					PullPolicy: corev1.PullIfNotPresent,
				},
			},
		},
	}
}

// GenerateTektonPipeline creates a Tekton Pipeline for automotive building process
func GenerateTektonPipeline(name, namespace string, buildConfig *BuildConfig) *tektonv1.Pipeline {
	pipeline := &tektonv1.Pipeline{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Pipeline",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
			},
		},
		Spec: tektonv1.PipelineSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name: "distro",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "autosd",
					},
					Description: "Build for this distro specification",
				},
				{
					Name: "target",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "qemu",
					},
					Description: "Build for this target",
				},
				{
					Name: "arch",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "aarch64",
					},
					Description: "Build for this architecture",
				},
				{
					Name: "export-format",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "image",
					},
					Description: "Export format for the image (qcow2, image)",
				},
				{
					Name: "mode",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "package",
					},
					Description: "Build mode (bootc, package, disk)",
				},
				{
					Name: "compression",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "gzip",
					},
					Description: "Compression algorithm for artifacts (gzip, xz)",
				},
				{
					Name: "artifact-name",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
					Description: "Base file name of the disk artifact (empty: <distro>-<target>)",
				},
				{
					Name: "automotive-image-builder",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getAutomotiveImageBuilderImage(),
					},
					Description: "automotive-image-builder container image to use for building",
				},
				{
					Name: "yq-helper-image",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getYQHelperImage(),
					},
					Description: "Container image for yq helper steps",
				},
				hermetoPrefetchParamSpec(buildConfig),
				ociRepoImageParamSpec(),
				resolveOnlyParamSpec(),
				{
					Name: "hermeto-image",
					Type: tektonv1.ParamTypeString,
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getHermetoImage(),
					},
					Description: "Hermeto image used to fetch and verify locked RPMs",
				},
				{
					Name:        "secret-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Secret reference for registry credentials (unused; task bundles built before push-secret-ref read it for the disk push)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "push-secret-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Name of the dockerconfigjson Secret the disk artifact push authenticates with",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "insecure-registry",
					Type:        tektonv1.ParamTypeString,
					Description: "Use insecure (skip TLS verify) for registry operations (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "container-push",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry URL to push bootc container to",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "build-disk-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Whether to build disk image from bootc container (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "export-oci",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry URL to push disk as OCI artifact",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-bucket",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 bucket name for artifact push",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-prefix",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 key prefix (path within bucket)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-endpoint",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 endpoint URL (for MinIO, Ceph, etc)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "s3-region",
					Type:        tektonv1.ParamTypeString,
					Description: "S3 region",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "us-east-1",
					},
				},
				{
					Name:        "s3-insecure-skip-tls-verify",
					Type:        tektonv1.ParamTypeString,
					Description: "Skip TLS certificate verification for the S3 endpoint (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "builder-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Custom builder image (skips auto-build if set)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "cluster-registry-route",
					Type:        tektonv1.ParamTypeString,
					Description: "External route for cluster image registry",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "builder-cache-policy",
					Type:        tektonv1.ParamTypeString,
					Description: "Builder freshness policy: validate resolved inputs online or reuse a cached digest; forced rebuilds take precedence",
					Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "validate"},
				},
				{
					Name:        "rebuild-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "Force rebuild of the bootc builder image (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "container-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Container reference for disk mode (aib to-disk-image)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				// Flash (Jumpstarter) parameters
				{
					Name:        "flash-enabled",
					Type:        tektonv1.ParamTypeString,
					Description: "Enable flashing the image to hardware via Jumpstarter (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "flash-image-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "OCI image reference to flash to the device",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-exporter-selector",
					Type:        tektonv1.ParamTypeString,
					Description: "Jumpstarter exporter selector label (e.g., 'board=j784s4evm')",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-exporter-name",
					Type:        tektonv1.ParamTypeString,
					Description: "Specific Jumpstarter exporter/device name (jmp create lease -n)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-cmd",
					Type:        tektonv1.ParamTypeString,
					Description: "Custom flash command (default: j storage flash oci://{image_uri})",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-lease-duration",
					Type:        tektonv1.ParamTypeString,
					Description: "Jumpstarter lease duration in HH:MM:SS format",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getDefaultLeaseDuration(),
					},
				},
				{
					Name:        "flash-lease-name",
					Type:        tektonv1.ParamTypeString,
					Description: "Existing Jumpstarter lease name to use instead of creating a new one",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-workspace-lease",
					Type:        tektonv1.ParamTypeString,
					Description: "Lease of the build's workspace, reused only while it is active and for the flash target",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "flash-lease-tags",
					Type:        tektonv1.ParamTypeString,
					Description: "Comma-separated key=value tags for the Jumpstarter lease",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "jumpstarter-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Container image for Jumpstarter CLI operations",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: automotivev1alpha1.DefaultJumpstarterImage,
					},
				},
				{
					Name:        "use-persistent-cache",
					Type:        tektonv1.ParamTypeString,
					Description: "Keep osbuild's store on the build-cache volume, which the workspace's PVC backs (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "secure-build",
					Type:        tektonv1.ParamTypeString,
					Description: "When true, attestation failures are fatal (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "reproducible",
					Type:        tektonv1.ParamTypeString,
					Description: "Save build sources, manifest, and lockfile as OCI referrers for reproduction (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
				{
					Name:        "task-bundle-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Digest-pinned OCI reference to the Tekton task bundle used for this build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "restore-sources-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "OCI image ref whose sources archive referrer will be restored before build",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Digest reference of the shared osbuild seed mounted at the seed volume, or empty for none",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-publish-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "Registry reference this build publishes its build root to as a seed, or empty for none",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-repositories",
					Type:        tektonv1.ParamTypeString,
					Description: "Mirrors, separated by spaces, whose packages count as the distro's when the build publishes its seed",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "seed-ttl",
					Type:        tektonv1.ParamTypeString,
					Description: "Seconds a seed's tag lasts after the last build published to it, or 0 for ever",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "0",
					},
				},
				{
					Name:        "custom-defines",
					Type:        tektonv1.ParamTypeString,
					Description: "Newline-separated custom build definitions (key=value pairs)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "aib-extra-args",
					Type:        tektonv1.ParamTypeString,
					Description: "Newline-separated extra arguments passed to AIB",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				traceIDParamSpec(),
			},
			Workspaces: []tektonv1.PipelineWorkspaceDeclaration{
				{Name: workspaceNameShared},
				{Name: "manifest-config-workspace"},
				{Name: "registry-auth", Optional: true},
				{Name: "s3-auth", Optional: true},
				{Name: "flash-oci-auth", Optional: true},
				{Name: "jumpstarter-client", Optional: true},
			},
			Results: []tektonv1.PipelineResult{
				{
					Name:        "artifact-filename",
					Description: "The final artifact filename produced by the build",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.build-image.results.artifact-filename)"},
				},
				{
					Name:        "builder-image",
					Description: "The builder image reference used for the build",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.build-image.results.builder-image)"},
				},
				{
					Name:        "lease-id",
					Description: "The Jumpstarter lease ID acquired during flash (empty if flash not enabled)",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.flash-image.results.lease-id)"},
				},
				{
					Name:        "build-timing",
					Description: "JSON timing breakdown of build phases in seconds",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.build-image.results.build-timing)"},
				},
				{
					Name:        "container-image-url",
					Description: "Pushed bootc container image URL",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.build-image.results.IMAGE_URL)"},
				},
				{
					Name:        "container-image-digest",
					Description: "Pushed bootc container image digest",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.build-image.results.IMAGE_DIGEST)"},
				},
				{
					Name:        "disk-artifact-url",
					Description: "Pushed disk artifact OCI URL",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.push-disk-artifact.results.IMAGE_URL)"},
				},
				{
					Name:        "disk-artifact-digest",
					Description: "Pushed disk artifact OCI digest",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.push-disk-artifact.results.IMAGE_DIGEST)"},
				},
				{
					Name:        "s3-artifact-url",
					Description: "S3 URL where the disk artifact was uploaded",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(tasks.push-disk-artifact-s3.results.S3_URL)"},
				},
				{
					Name:        "IMAGES",
					Description: "Newline-separated image@digest list for Tekton Chains attestation",
					Value:       tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(finally.collect-images-result.results.IMAGES)"},
				},
			},
			Tasks: []tektonv1.PipelineTask{
				{
					Name:    PipelineTaskBuildImage,
					TaskRef: buildTaskRef("build-automotive-image", namespace, buildConfig),
					Params: append(
						[]tektonv1.Param{
							{
								Name:  "target-architecture",
								Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "$(params.arch)"},
							},
						},
						append(
							pipelinePassthroughParams(
								"distro", "target", "mode", "export-format", "compression", "artifact-name",
								"automotive-image-builder", "container-push", "build-disk-image",
								"export-oci", "builder-image", "cluster-registry-route",
								"container-ref", "rebuild-builder", "builder-cache-policy", "use-persistent-cache",
								"yq-helper-image", "hermeto-image", "oci-repo-image", "hermeto-prefetch", "resolve-only", "secure-build", "reproducible", "restore-sources-ref", "insecure-registry",
								"seed-ref", "seed-publish-ref", "seed-repositories", "seed-ttl",
							),
							traceIDPipelineParam(),
						)...,
					),
					Workspaces: []tektonv1.WorkspacePipelineTaskBinding{
						{Name: workspaceNameShared, Workspace: workspaceNameShared},
						{Name: "manifest-config-workspace", Workspace: "manifest-config-workspace"},
						{Name: "registry-auth", Workspace: "registry-auth"},
					},
					Timeout: &metav1.Duration{Duration: time.Duration(buildConfig.getBuildTimeoutMinutes()) * time.Minute},
				},
				{
					Name:    "push-disk-artifact",
					TaskRef: buildTaskRef("push-artifact-registry", namespace, buildConfig),
					Params: []tektonv1.Param{
						{
							Name: "distro",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.distro)",
							},
						},
						{
							Name: "target",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.target)",
							},
						},
						{
							Name: "arch",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.arch)",
							},
						},
						{
							Name: "export-format",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.export-format)",
							},
						},
						{
							Name: "repository-url",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.export-oci)",
							},
						},
						{
							Name: "secret-ref",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.push-secret-ref)",
							},
						},
						{
							Name: "artifact-filename",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.artifact-filename)",
							},
						},
						{
							Name: "builder-image",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.builder-image)",
							},
						},
						{
							Name: "aib-version",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.aib-version)",
							},
						},
						{
							Name: "automotive-image-builder",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.automotive-image-builder)",
							},
						},
						{
							Name: "aib-command",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.aib-command)",
							},
						},
						{
							Name: "expected-artifact-digest",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.ARTIFACT_INTEGRITY_DIGEST)",
							},
						},
						{
							Name: "secure-build",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.secure-build)",
							},
						},
						{
							Name: "insecure-registry",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.insecure-registry)",
							},
						},
						{
							Name: "reproducible",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.reproducible)",
							},
						},
						{
							Name: "task-bundle-ref",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.task-bundle-ref)",
							},
						},
						{
							Name: "custom-defines",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.custom-defines)",
							},
						},
						{
							Name: "aib-extra-args",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.aib-extra-args)",
							},
						},
						{
							Name: "yq-helper-image",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.yq-helper-image)",
							},
						},
						traceIDPipelineParam(),
					},
					Workspaces: []tektonv1.WorkspacePipelineTaskBinding{
						{Name: workspaceNameShared, Workspace: workspaceNameShared},
					},
					RunAfter: []string{PipelineTaskBuildImage},
					When: []tektonv1.WhenExpression{
						{
							Input:    "$(params.export-oci)",
							Operator: "notin",
							Values:   []string{"", "null"},
						},
					},
				},
				{
					Name:    "push-disk-artifact-s3",
					TaskRef: buildTaskRef("push-artifact-s3", namespace, buildConfig),
					Params: []tektonv1.Param{
						{
							Name: "yq-helper-image",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.yq-helper-image)",
							},
						},
						traceIDPipelineParam(),
						{
							Name: "s3-bucket",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.s3-bucket)",
							},
						},
						{
							Name: "s3-prefix",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.s3-prefix)",
							},
						},
						{
							Name: "s3-endpoint",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.s3-endpoint)",
							},
						},
						{
							Name: "s3-region",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.s3-region)",
							},
						},
						{
							Name: "s3-insecure-skip-tls-verify",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.s3-insecure-skip-tls-verify)",
							},
						},
						{
							Name: "artifact-filename",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(tasks.build-image.results.artifact-filename)",
							},
						},
					},
					Workspaces: []tektonv1.WorkspacePipelineTaskBinding{
						{Name: workspaceNameShared, Workspace: workspaceNameShared},
						{Name: "s3-auth", Workspace: "s3-auth"},
					},
					RunAfter: []string{"build-image"},
					When: []tektonv1.WhenExpression{
						{
							Input:    "$(params.s3-bucket)",
							Operator: "notin",
							Values:   []string{"", "null"},
						},
					},
				},
				{
					Name:    "flash-image",
					TaskRef: buildTaskRef("flash-image", namespace, buildConfig),
					Params: []tektonv1.Param{
						{
							Name: "image-ref",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-image-ref)",
							},
						},
						{
							Name: "exporter-selector",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-exporter-selector)",
							},
						},
						{
							Name: "exporter-name",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-exporter-name)",
							},
						},
						{
							Name: "flash-cmd",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-cmd)",
							},
						},
						{
							Name: "lease-duration",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-lease-duration)",
							},
						},
						{
							Name: "lease-name",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-lease-name)",
							},
						},
						{
							Name: FlashWorkspaceLeaseParam,
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-workspace-lease)",
							},
						},
						{
							Name: "lease-tags",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.flash-lease-tags)",
							},
						},
						{
							Name: "jumpstarter-image",
							Value: tektonv1.ParamValue{
								Type:      tektonv1.ParamTypeString,
								StringVal: "$(params.jumpstarter-image)",
							},
						},
						traceIDPipelineParam(),
					},
					Workspaces: []tektonv1.WorkspacePipelineTaskBinding{
						{Name: "jumpstarter-client", Workspace: "jumpstarter-client"},
						{Name: "flash-oci-auth", Workspace: "flash-oci-auth"},
					},
					// Flash runs after push-disk-artifact (if it ran) or build-image.
					// flash-enabled is set only for a resolved flash target, which
					// is an exporter selector, a named exporter, or both; a named
					// exporter alone leaves the selector empty.
					RunAfter: []string{"push-disk-artifact"},
					When: []tektonv1.WhenExpression{
						{
							Input:    "$(params.flash-enabled)",
							Operator: "in",
							Values:   []string{"true"},
						},
					},
					Timeout: &metav1.Duration{Duration: time.Duration(buildConfig.getFlashTimeoutMinutes()) * time.Minute},
				},
			},
			Finally: []tektonv1.PipelineTask{
				{
					Name: "collect-images-result",
					TaskSpec: &tektonv1.EmbeddedTask{
						TaskSpec: tektonv1.TaskSpec{
							Workspaces: []tektonv1.WorkspaceDeclaration{
								{Name: workspaceNameShared, MountPath: "/workspace/shared"},
							},
							Results: []tektonv1.TaskResult{
								{
									Name:        "IMAGES",
									Description: "Newline-separated image@digest list for Tekton Chains attestation",
								},
							},
							Steps: []tektonv1.Step{
								{
									Name:  "collect",
									Image: buildConfig.getYQHelperImage(),
									Script: `#!/bin/sh
# Read results from workspace files written by build/push tasks.
# This avoids referencing results from potentially-skipped tasks.
CHAINS_DIR="/workspace/shared/.chains"
IMAGES=""
if [ -f "$CHAINS_DIR/container/url" ] && [ -f "$CHAINS_DIR/container/digest" ]; then
  url=$(cat "$CHAINS_DIR/container/url")
  digest=$(cat "$CHAINS_DIR/container/digest")
  if [ -n "$url" ] && [ -n "$digest" ]; then
    IMAGES="${url}@${digest}"
  fi
fi
if [ -f "$CHAINS_DIR/disk/url" ] && [ -f "$CHAINS_DIR/disk/digest" ]; then
  url=$(cat "$CHAINS_DIR/disk/url")
  digest=$(cat "$CHAINS_DIR/disk/digest")
  if [ -n "$url" ] && [ -n "$digest" ]; then
    if [ -n "$IMAGES" ]; then
      IMAGES="${IMAGES}
"
    fi
    IMAGES="${IMAGES}${url}@${digest}"
  fi
fi
printf '%s' "$IMAGES" > "$(results.IMAGES.path)"
`,
								},
							},
						},
					},
					Workspaces: []tektonv1.WorkspacePipelineTaskBinding{
						{Name: workspaceNameShared, Workspace: workspaceNameShared},
					},
				},
			},
		},
	}

	return pipeline
}

func buildEnvFrom(envSecretRef string) []corev1.EnvFromSource {
	if envSecretRef == "" {
		return nil
	}

	return []corev1.EnvFromSource{
		{
			SecretRef: &corev1.SecretEnvSource{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: envSecretRef,
				},
			},
		},
	}
}

// GeneratePrepareBuilderTask creates a Tekton Task that checks for/builds the aib-build helper container
func GeneratePrepareBuilderTask(namespace string, buildConfig *BuildConfig) *tektonv1.Task {
	task := &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Task",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "prepare-builder",
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: tektonv1.TaskSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name:        "distro",
					Type:        tektonv1.ParamTypeString,
					Description: "Distribution to build helper for",
				},
				{
					Name:        "builder-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Optional: use this builder image instead of auto-building",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "automotive-image-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "AIB container image to use for building",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: automotivev1alpha1.DefaultAutomotiveImageBuilderImage,
					},
				},
				{
					Name:        "cluster-registry-route",
					Type:        tektonv1.ParamTypeString,
					Description: "External route for cluster image registry (for nested container access)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "target-architecture",
					Type:        tektonv1.ParamTypeString,
					Description: "Target architecture for the builder image (amd64, arm64)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "amd64",
					},
				},
				{
					Name:        "builder-cache-policy",
					Type:        tektonv1.ParamTypeString,
					Description: "Builder freshness policy: validate resolved inputs online or reuse a cached digest; forced rebuilds take precedence",
					Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "validate"},
				},
				{
					Name:        "rebuild-builder",
					Type:        tektonv1.ParamTypeString,
					Description: "Force rebuild of the bootc builder image (true/false)",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "false",
					},
				},
			},
			Results: []tektonv1.TaskResult{
				{
					Name:        "builder-image-ref",
					Description: "The builder image reference to use for disk builds",
				},
			},
			StepTemplate: &tektonv1.StepTemplate{
				SecurityContext: &corev1.SecurityContext{
					Privileged: new(true),
					SELinuxOptions: &corev1.SELinuxOptions{
						Type: "unconfined_t",
					},
				},
			},
			Workspaces: []tektonv1.WorkspaceDeclaration{
				{
					Name:        "manifest-config-workspace",
					Description: "Workspace for manifest configuration (custom definitions)",
					MountPath:   "/workspace/manifest-config",
					Optional:    true,
				},
			},
			Steps: []tektonv1.Step{
				{
					Name:    "prepare-builder",
					Image:   "$(params.automotive-image-builder)",
					Timeout: &metav1.Duration{Duration: 30 * time.Minute},
					Env: []corev1.EnvVar{
						{
							Name:  "DISTRO",
							Value: "$(params.distro)",
						},
						{
							Name:  "BUILDER_IMAGE",
							Value: "$(params.builder-image)",
						},
						{
							Name:  "RESULT_PATH",
							Value: "$(results.builder-image-ref.path)",
						},
						{
							Name:  "CLUSTER_REGISTRY_ROUTE",
							Value: "$(params.cluster-registry-route)",
						},
						{
							Name:  "TARGET_ARCH",
							Value: "$(params.target-architecture)",
						},
						{
							Name:  "BUILDER_CACHE_POLICY",
							Value: "$(params.builder-cache-policy)",
						},
						{
							Name:  "REBUILD_BUILDER",
							Value: "$(params.rebuild-builder)",
						},
						{
							Name:  "AIB_IMAGE",
							Value: "$(params.automotive-image-builder)",
						},
						{
							Name:  "USE_MEMORY_VOLUMES",
							Value: fmt.Sprintf("%t", buildConfig != nil && buildConfig.UseMemoryVolumes),
						},
					},
					Script: BuildBuilderScript,
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "dev",
							MountPath: "/dev",
						},
						{
							Name:      volumeNameContainerStorage,
							MountPath: "/var/lib/containers/storage",
						},
						{
							Name:      "run-osbuild",
							MountPath: "/run/osbuild",
						},
						{
							Name:      "var-tmp",
							MountPath: "/var/tmp",
						},
						{
							Name:      "custom-ca",
							MountPath: "/etc/pki/ca-trust/custom",
							ReadOnly:  true,
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "dev",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: "/dev",
						},
					},
				},
				{
					Name: volumeNameContainerStorage,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "run-osbuild",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name: "var-tmp",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
				{
					Name:         "custom-ca",
					VolumeSource: trustedCABundleVolumeSource(buildConfig),
				},
			},
		},
	}

	if buildConfig != nil && buildConfig.UseMemoryVolumes {
		for i := range task.Spec.Volumes {
			vol := &task.Spec.Volumes[i]

			if vol.Name == volumeNameContainerStorage || vol.Name == "run-osbuild" || vol.Name == "var-tmp" {
				vol.EmptyDir = &corev1.EmptyDirVolumeSource{
					Medium: corev1.StorageMediumMemory,
				}
				if buildConfig.MemoryVolumeSize != "" {
					sizeLimit := resource.MustParse(buildConfig.MemoryVolumeSize)
					vol.EmptyDir.SizeLimit = &sizeLimit
				}
			}
		}
	}

	return task
}

// GenerateFlashTask creates a Tekton Task for flashing images to hardware via Jumpstarter
func GenerateFlashTask(namespace string, buildConfig *BuildConfig) *tektonv1.Task {
	return &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "tekton.dev/v1",
			Kind:       "Task",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "flash-image",
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: tektonv1.TaskSpec{
			Params: []tektonv1.ParamSpec{
				{
					Name:        "image-ref",
					Type:        tektonv1.ParamTypeString,
					Description: "OCI image reference to flash to the device",
				},
				{
					Name:        "exporter-selector",
					Type:        tektonv1.ParamTypeString,
					Description: "Jumpstarter exporter selector label (e.g., 'board=j784s4evm')",
				},
				{
					Name:        "exporter-name",
					Type:        tektonv1.ParamTypeString,
					Description: "Specific Jumpstarter exporter/device name (jmp create lease -n)",
				},
				{
					Name:        "flash-cmd",
					Type:        tektonv1.ParamTypeString,
					Description: "Command to run for flashing (default: j storage flash oci://{image_uri})",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "lease-duration",
					Type:        tektonv1.ParamTypeString,
					Description: "Lease duration in HH:MM:SS format",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: buildConfig.getDefaultLeaseDuration(),
					},
				},
				{
					Name:        "lease-name",
					Type:        tektonv1.ParamTypeString,
					Description: "Existing Jumpstarter lease name to use instead of creating a new one",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        FlashWorkspaceLeaseParam,
					Type:        tektonv1.ParamTypeString,
					Description: "Workspace lease to reuse while it is active and matches the exporter selector",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "lease-tags",
					Type:        tektonv1.ParamTypeString,
					Description: "Comma-separated key=value tags for the Jumpstarter lease",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: "",
					},
				},
				{
					Name:        "jumpstarter-image",
					Type:        tektonv1.ParamTypeString,
					Description: "Container image for Jumpstarter CLI operations",
					Default: &tektonv1.ParamValue{
						Type:      tektonv1.ParamTypeString,
						StringVal: automotivev1alpha1.DefaultJumpstarterImage,
					},
				},
				traceIDParamSpec(),
			},
			Results: []tektonv1.TaskResult{
				{
					Name:        "lease-id",
					Type:        tektonv1.ResultsTypeString,
					Description: "The Jumpstarter lease ID acquired for the device",
				},
			},
			Workspaces: []tektonv1.WorkspaceDeclaration{
				{
					Name:        "jumpstarter-client",
					Description: "Workspace containing the Jumpstarter client config (client.yaml)",
					MountPath:   "/workspace/jumpstarter-client",
					Optional:    true,
				},
				{
					Name:        "flash-oci-auth",
					Description: "Workspace containing OCI credentials (username, password) for flash image pull",
					MountPath:   "/workspace/flash-oci-auth",
					Optional:    true,
				},
			},
			Steps: []tektonv1.Step{
				{
					Name:  "flash",
					Image: "$(params.jumpstarter-image)",
					Env: []corev1.EnvVar{
						{
							Name:  "IMAGE_REF",
							Value: "$(params.image-ref)",
						},
						{
							Name:  "EXPORTER_SELECTOR",
							Value: "$(params.exporter-selector)",
						},
						{
							Name:  "EXPORTER_NAME",
							Value: "$(params.exporter-name)",
						},
						{
							Name:  "FLASH_CMD",
							Value: "$(params.flash-cmd)",
						},
						{
							Name:  "LEASE_DURATION",
							Value: "$(params.lease-duration)",
						},
						{
							Name:  "EXISTING_LEASE",
							Value: "$(params.lease-name)",
						},
						{
							Name:  "WORKSPACE_LEASE",
							Value: "$(params.workspace-lease-name)",
						},
						{
							Name:  "LEASE_TAGS",
							Value: "$(params.lease-tags)",
						},
						{
							Name:  "JMP_CLIENT_CONFIG",
							Value: "/workspace/jumpstarter-client/client.yaml",
						},
						{
							Name:  "FLASH_OCI_AUTH_PATH",
							Value: "/workspace/flash-oci-auth",
						},
						{
							Name:  "RESULTS_LEASE_ID_PATH",
							Value: "$(results.lease-id.path)",
						},
						traceIDEnvVar(),
					},
					Script:  FlashImageScript,
					Timeout: &metav1.Duration{Duration: time.Duration(buildConfig.getFlashTimeoutMinutes()) * time.Minute},
				},
			},
		},
	}
}

// SealedTaskRunLabel is the label used to identify reseal-operation TaskRuns in the API.
const SealedTaskRunLabel = "automotive.sdv.cloud.redhat.com/reseal-taskrun"

// SealedOperationNames is the list of sealed operation names (used for task names and validation).
var SealedOperationNames = []string{"prepare-reseal", "reseal", "extract-for-signing", "inject-signed"}

// SealedTaskName returns the Tekton Task name for a reseal operation (e.g. "prepare-reseal" -> "prepare-reseal").
func SealedTaskName(operation string) string {
	return operation
}

// sealedTaskSpec returns the common TaskSpec for all sealed tasks (shared params, workspaces, step script).
func sealedTaskSpec(operation string, buildConfig *BuildConfig) tektonv1.TaskSpec {
	return tektonv1.TaskSpec{
		Params: []tektonv1.ParamSpec{
			{
				Name:        "input-ref",
				Type:        tektonv1.ParamTypeString,
				Description: "OCI/container reference to the input image",
			},
			{
				Name:        "output-ref",
				Type:        tektonv1.ParamTypeString,
				Description: "OCI/container reference where to push the result",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: ""},
			},
			{
				Name:        "signed-ref",
				Type:        tektonv1.ParamTypeString,
				Description: "OCI reference to signed artifacts (required for inject-signed)",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: ""},
			},
			{
				Name:        "aib-image",
				Type:        tektonv1.ParamTypeString,
				Description: "AIB container image",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: automotivev1alpha1.DefaultAutomotiveImageBuilderImage},
			},
			{
				Name:        "builder-image",
				Type:        tektonv1.ParamTypeString,
				Description: "Builder container image for reseal operations",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: ""},
			},
			{
				Name:        "architecture",
				Type:        tektonv1.ParamTypeString,
				Description: "Target architecture (e.g., amd64, arm64); auto-detected if empty",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: ""},
			},
			{
				Name:        "insecure-registry",
				Type:        tektonv1.ParamTypeString,
				Description: "Use insecure (skip TLS verify) for registry operations (true/false)",
				Default:     &tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: "false"},
			},
		},
		Results: []tektonv1.TaskResult{
			{
				Name:        "output-container",
				Description: "Reference to the output container image",
			},
		},
		Workspaces: []tektonv1.WorkspaceDeclaration{
			{Name: "shared", Description: "Workspace for input/output artifacts", MountPath: "/workspace/shared"},
			{Name: "registry-auth", Description: "Optional registry credentials", MountPath: "/workspace/registry-auth", Optional: true},
			{Name: "sealing-key", Description: "Optional secret containing sealing key (data key 'private-key')", MountPath: "/workspace/sealing-key", Optional: true},
			{Name: "sealing-key-password", Description: "Optional secret containing key password (data key 'password')", MountPath: "/workspace/sealing-key-password", Optional: true},
		},
		StepTemplate: &tektonv1.StepTemplate{
			SecurityContext: &corev1.SecurityContext{
				Privileged: new(true),
				SELinuxOptions: &corev1.SELinuxOptions{
					Type: "unconfined_t",
				},
			},
		},
		Steps: []tektonv1.Step{
			{
				Name:  "run-op",
				Image: "$(params.aib-image)",
				Env: []corev1.EnvVar{
					{Name: "OPERATION", Value: operation},
					{Name: "INPUT_REF", Value: "$(params.input-ref)"},
					{Name: "OUTPUT_REF", Value: "$(params.output-ref)"},
					{Name: "SIGNED_REF", Value: "$(params.signed-ref)"},
					{Name: "WORKSPACE", Value: "/workspace/shared"},
					{Name: "REGISTRY_AUTH_PATH", Value: "/workspace/registry-auth"},
					{Name: "BUILDER_IMAGE", Value: "$(params.builder-image)"},
					{Name: "AIB_IMAGE", Value: "$(params.aib-image)"},
					{Name: "ARCHITECTURE", Value: "$(params.architecture)"},
					{Name: "INSECURE_REGISTRY", Value: "$(params.insecure-registry)"},
					{Name: "RESULT_PATH", Value: "$(results.output-container.path)"},
				},
				Script:  SealedOperationScript,
				Timeout: &metav1.Duration{Duration: 2 * time.Hour},
				VolumeMounts: []corev1.VolumeMount{
					{
						Name:      "dev",
						MountPath: "/dev",
					},
					{
						Name:      volumeNameContainerStorage,
						MountPath: "/var/lib/containers/storage",
					},
					{
						Name:      "var-tmp",
						MountPath: "/var/tmp",
					},
					{
						Name:      "custom-ca",
						MountPath: "/etc/pki/ca-trust/custom",
						ReadOnly:  true,
					},
					{
						Name:      "sysfs",
						MountPath: "/sys",
					},
				},
			},
		},
		Volumes: []corev1.Volume{
			{
				Name: "dev",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/dev",
					},
				},
			},
			{
				Name: volumeNameContainerStorage,
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{},
				},
			},
			{
				Name: "var-tmp",
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{},
				},
			},
			{
				Name:         "custom-ca",
				VolumeSource: trustedCABundleVolumeSource(buildConfig),
			},
			{
				Name: "sysfs",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/sys",
					},
				},
			},
		},
	}
}

// GenerateSealedTaskForOperation creates a Tekton Task for one sealed operation (e.g. sealed-prepare-reseal).
func GenerateSealedTaskForOperation(namespace, operation string, buildConfig ...*BuildConfig) *tektonv1.Task {
	var cfg *BuildConfig
	if len(buildConfig) > 0 {
		cfg = buildConfig[0]
	}
	task := &tektonv1.Task{
		TypeMeta: metav1.TypeMeta{APIVersion: "tekton.dev/v1", Kind: "Task"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      SealedTaskName(operation),
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "automotive-dev-operator",
				"app.kubernetes.io/part-of":    "automotive-dev",
			},
		},
		Spec: sealedTaskSpec(operation, cfg),
	}

	return task
}

// GenerateSealedTasks returns all four sealed-operation Tasks for the given namespace (for OperatorConfig).
func GenerateSealedTasks(namespace string, buildConfig ...*BuildConfig) []*tektonv1.Task {
	var cfg *BuildConfig
	if len(buildConfig) > 0 {
		cfg = buildConfig[0]
	}
	out := make([]*tektonv1.Task, 0, len(SealedOperationNames))
	for _, op := range SealedOperationNames {
		out = append(out, GenerateSealedTaskForOperation(namespace, op, cfg))
	}
	return out
}

// GenerateBuildBuilderJob creates a Job to build the aib-build helper container
func GenerateBuildBuilderJob(namespace, distro, targetRegistry, aibImage string) *corev1.Pod {
	if aibImage == "" {
		aibImage = automotivev1alpha1.DefaultAutomotiveImageBuilderImage
	}

	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "v1",
			Kind:       "Pod",
		},
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "build-helper-" + distro + "-",
			Namespace:    namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":           "automotive-dev-operator",
				"app.kubernetes.io/component":            "build-helper",
				"automotive.sdv.cloud.redhat.com/distro": distro,
			},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:      corev1.RestartPolicyNever,
			ServiceAccountName: automotivev1alpha1.BuildServiceAccountName,
			Containers: []corev1.Container{
				{
					Name:  "build-helper",
					Image: aibImage,
					SecurityContext: &corev1.SecurityContext{
						Privileged: new(true),
						SELinuxOptions: &corev1.SELinuxOptions{
							Type: "unconfined_t",
						},
					},
					Command: []string{"/bin/sh", "-c"},
					Args:    []string{BuildBuilderScript},
					Env: []corev1.EnvVar{
						{
							Name:  "DISTRO",
							Value: distro,
						},
						{
							Name:  "TARGET_REGISTRY",
							Value: targetRegistry,
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "dev",
							MountPath: "/dev",
						},
						{
							Name:      volumeNameContainerStorage,
							MountPath: "/var/lib/containers/storage",
						},
						{
							Name:      "run-osbuild",
							MountPath: "/run/osbuild",
						},
						{
							Name:      "var-tmp",
							MountPath: "/var/tmp",
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "dev",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: "/dev",
						},
					},
				},
				{
					Name: volumeNameContainerStorage,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium: corev1.StorageMediumMemory,
						},
					},
				},
				{
					Name: "run-osbuild",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium: corev1.StorageMediumMemory,
						},
					},
				},
				{
					Name: "var-tmp",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium: corev1.StorageMediumMemory,
						},
					},
				},
			},
		},
	}
}
