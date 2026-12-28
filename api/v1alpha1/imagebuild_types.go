/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ImageBuild phase constants for Status.Phase.
const (
	ImageBuildPhasePending   = "Pending"
	ImageBuildPhaseUploading = "Uploading"
	ImageBuildPhaseBuilding  = "Building"
	ImageBuildPhaseCompleted = "Completed"
	ImageBuildPhaseFailed    = "Failed"
	ImageBuildPhaseCancelled = "Cancelled"
	ImageBuildPhaseExpired   = "Expired"
)

// ImageBuild condition types for Status.Conditions.
const (
	ImageBuildConditionReady       = "Ready"
	ImageBuildConditionProgressing = "Progressing"
)

// IsTerminalBuildPhase reports whether phase is a final build state.
func IsTerminalBuildPhase(phase string) bool {
	return phase == ImageBuildPhaseCompleted || phase == ImageBuildPhaseFailed ||
		phase == ImageBuildPhaseCancelled || phase == ImageBuildPhaseExpired
}

// ImageBuildSpec defines the desired state of ImageBuild
// +kubebuilder:printcolumn:name="StorageClass",type=string,JSONPath=`.spec.storageClass`
// +kubebuilder:validation:XValidation:rule="!has(self.reproducible) || !self.reproducible || self.secureBuild",message="reproducible builds require secureBuild to be true"
// +kubebuilder:validation:XValidation:rule="!has(self.secureBuild) || !self.secureBuild || !has(self.aib) || !has(self.aib.ociRepoImages) || self.aib.ociRepoImages.all(ref, ref.matches('^.+@sha256:[a-fA-F0-9]{64}$'))",message="secure builds require digest-pinned OCI repository images"
// +kubebuilder:validation:XValidation:rule="!(has(self.export) && has(self.export.disk) && has(self.export.disk.oci) && size(self.export.disk.oci) > 0) || (has(self.pushSecretRef) && size(self.pushSecretRef) > 0)",message="pushSecretRef is required when export.disk.oci is set"
// +kubebuilder:validation:XValidation:rule="!(has(self.export) && has(self.export.disk) && has(self.export.disk.oci) && size(self.export.disk.oci) > 0) || (has(self.secretRef) && size(self.secretRef) > 0) || (has(self.export) && has(self.export.useServiceAccountAuth) && self.export.useServiceAccountAuth)",message="secretRef is required when export.disk.oci is set (unless useServiceAccountAuth is true)"
// +kubebuilder:validation:XValidation:rule="!(has(self.export) && has(self.export.container) && size(self.export.container) > 0) || (has(self.secretRef) && size(self.secretRef) > 0) || (has(self.export) && has(self.export.useServiceAccountAuth) && self.export.useServiceAccountAuth)",message="secretRef is required when export.container is set (unless useServiceAccountAuth is true)"
// +kubebuilder:validation:XValidation:rule="!has(self.aib) || !has(self.aib.gitSource) || ((!has(self.workspace) || size(self.workspace) == 0) && (!has(self.buildCachePVC) || size(self.buildCachePVC) == 0))",message="Git sources cannot be combined with workspace or build cache PVC"
type ImageBuildSpec struct {
	// +kubebuilder:validation:MaxLength=512
	// +optional
	ExternalID string `json:"externalId,omitempty"`
	// CallbackSecretRef holds the endpoint and HMAC key outside this resource.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	CallbackSecretRef string `json:"callbackSecretRef,omitempty"`
	// ─── Common fields ───

	// Architecture specifies the target architecture (e.g., "amd64", "arm64")
	Architecture string `json:"architecture,omitempty"`

	// StorageClass is the name of the storage class to use for the build PVC
	StorageClass string `json:"storageClass,omitempty"`

	// RuntimeClassName specifies the runtime class to use for the build pod
	RuntimeClassName string `json:"runtimeClassName,omitempty"`

	// SecretRef is the name of the secret with the registry credentials the build task
	// uses, such as for the export.container push. Unless useServiceAccountAuth is set,
	// flash also pulls export.disk.oci with it, so a disk export requires it.
	// The secret should contain keys like REGISTRY_AUTH_FILE for authentication
	SecretRef string `json:"secretRef,omitempty"`

	// PushSecretRef is the name of the kubernetes.io/dockerconfigjson secret the
	// export.disk.oci push authenticates with. It is separate from SecretRef because
	// the disk can go to a different registry than the container (for example the
	// internal registry while export.container is external).
	PushSecretRef string `json:"pushSecretRef,omitempty"`

	// ─── Nested configuration ───

	// AIB contains automotive-image-builder specific configuration
	AIB *AIBSpec `json:"aib,omitempty"`

	// Export contains configuration for exporting build artifacts
	Export *ExportSpec `json:"export,omitempty"`

	// Flash contains configuration for flashing the built image to hardware via Jumpstarter
	Flash *FlashSpec `json:"flash,omitempty"`

	// BuildCachePVC is the name of a PVC to mount as the osbuild build cache directory.
	// When set, the build pod mounts this PVC and passes --build-dir to AIB,
	// enabling osbuild checkpoint reuse and dnf cache persistence across builds.
	// +optional
	BuildCachePVC string `json:"buildCachePVC,omitempty"`

	// Workspace is the name of the Workspace CR this build belongs to.
	// When set, the controller writes the acquired lease back to the workspace
	// on completion so subsequent builds can reuse it.
	// +optional
	Workspace string `json:"workspace,omitempty"`

	// SecureBuild enables supply chain security for this build.
	// When true, pipeline tasks are resolved from the signed Tekton Bundle
	// specified in TaskBundleRef instead of cluster-installed tasks.
	// +optional
	SecureBuild bool `json:"secureBuild,omitempty"`

	// TaskBundleRef is the digest-pinned OCI reference to the Tekton Bundle
	// used for this build. Set automatically by the Build API from the
	// OperatorConfig at request time to prevent TOCTOU races.
	// +optional
	TaskBundleRef string `json:"taskBundleRef,omitempty"`

	// Reproducible enables full build provenance: saves RPMs, AIB manifest and lockfile,
	// and task bundle ref as OCI referrers for future reproduction.
	// Requires SecureBuild to be true for task bundle pinning.
	// +optional
	Reproducible bool `json:"reproducible,omitempty"`

	// RestoreSourcesRef is the OCI image reference from a prior reproducible build.
	// The build pod will pull the sources archive (OCI referrer) attached to this
	// image and pre-populate the osbuild store, ensuring identical RPM inputs.
	// +optional
	RestoreSourcesRef string `json:"restoreSourcesRef,omitempty"`

	// TTL is the time-to-live for this build. After this duration past its
	// completion, the build transitions to the Expired phase and its resources
	// (PipelineRuns, TaskRuns, PVCs, registry images) are cleaned up.
	// The ImageBuild CR itself is preserved. In-progress builds never expire.
	// Uses Go duration format (e.g. "24h", "72h", "168h").
	// Empty uses the OperatorConfig default. Set to "0" to disable expiry.
	// +optional
	TTL string `json:"ttl,omitempty"`
}

// FlashSpec defines configuration for flashing images to hardware via Jumpstarter
// The exporter selector and flash command are derived from OperatorConfig's JumpstarterTargetMappings
// based on the AIB target field
// +kubebuilder:validation:XValidation:rule="!(has(self.leaseName) && size(self.leaseName) > 0 && has(self.exporterName) && size(self.exporterName) > 0)",message="exporterName cannot be used with an existing lease"
type FlashSpec struct {
	// ClientConfigSecretRef is the name of the secret containing the Jumpstarter client config
	// The secret should have a key "client.yaml" with the config contents
	// If set, flash is enabled automatically
	ClientConfigSecretRef string `json:"clientConfigSecretRef,omitempty"`

	// LeaseDuration is the duration for the device lease in HH:MM:SS format
	// +kubebuilder:default="03:00:00"
	LeaseDuration string `json:"leaseDuration,omitempty"`

	// LeaseName is an existing Jumpstarter lease name to use instead of creating a new one
	// Mutually exclusive with LeaseDuration
	// +optional
	LeaseName string `json:"leaseName,omitempty"`

	// FlashCmd overrides the flash command from OperatorConfig target mappings
	// +optional
	FlashCmd string `json:"flashCmd,omitempty"`

	// ExporterSelector overrides the exporter selector from OperatorConfig target mappings
	// When set, the target-based lookup is skipped entirely
	// +optional
	ExporterSelector string `json:"exporterSelector,omitempty"`

	// ExporterName targets a specific Jumpstarter exporter/device by name.
	// The flash leases that device with `jmp create lease -n`, so a named
	// exporter needs no target mapping. When a selector is also set, or comes
	// from the target mapping, Jumpstarter checks the named exporter against it
	// and rejects the lease if they do not match.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ExporterName string `json:"exporterName,omitempty"`

	// LeaseTags are additional key=value tags for the Jumpstarter lease (comma-separated)
	// +optional
	LeaseTags string `json:"leaseTags,omitempty"`
}

// AIBSpec defines the automotive-image-builder configuration
// +kubebuilder:validation:XValidation:rule="(has(self.manifest) ? bytes(self.manifest).size() : 0) + (has(self.lockfile) ? bytes(self.lockfile).size() : 0) <= 921600",message="manifest and lockfile must not exceed 921600 bytes combined"
// +kubebuilder:validation:XValidation:rule="!has(self.gitSource) || ((!has(self.manifest) || bytes(self.manifest).size() == 0) && (!has(self.lockfile) || bytes(self.lockfile).size() == 0) && (!has(self.mode) || self.mode != 'disk') && (!has(self.inputFilesServer) || !self.inputFilesServer))",message="Git sources cannot be combined with inline manifest/lockfile, disk mode, or uploads"
type AIBSpec struct {
	// GitSource supplies the manifest and files instead of inline content.
	// +optional
	GitSource *GitSource `json:"gitSource,omitempty"`

	// Distro specifies the distribution to build for (e.g., "autosd")
	// +kubebuilder:validation:Required
	Distro string `json:"distro"`

	// Target specifies the build target platform (e.g., "qemu", "aws")
	// +kubebuilder:validation:Required
	Target string `json:"target"`

	// Mode specifies the build mode
	// +kubebuilder:validation:Enum=package;bootc;disk
	// +kubebuilder:default=package
	Mode string `json:"mode,omitempty"`

	// Manifest holds the inline AIB manifest YAML content
	// +kubebuilder:validation:MaxLength=921600
	Manifest string `json:"manifest,omitempty" yaml:"manifest,omitempty"`

	// ResolveOnly generates a dependency lockfile without assembling an image.
	// +optional
	ResolveOnly bool `json:"resolveOnly,omitempty"`

	// Lockfile holds the JSON dependency lock generated by AIB resolve.
	// +kubebuilder:validation:MaxLength=921600
	// +optional
	Lockfile string `json:"lockfile,omitempty"`

	// ManifestFileName is the original filename of the manifest, used for naming the file
	// when writing it to disk before invoking automotive-image-builder
	ManifestFileName string `json:"manifestFileName,omitempty" yaml:"manifestFileName,omitempty"`

	// Image specifies the automotive-image-builder container image to use
	// If not specified, the default from OperatorConfig is used
	Image string `json:"image,omitempty"`

	// BuilderImage specifies a custom osbuild builder container image
	// If not specified for bootc builds, one is automatically built and cached
	BuilderImage string `json:"builderImage,omitempty"`

	// RebuildBuilder forces rebuilding the bootc builder image even if a cached version exists in the registry.
	RebuildBuilder bool `json:"rebuildBuilder,omitempty"`

	// BuilderCachePolicy controls automatic helper freshness checks. Validate checks
	// resolved inputs online; reuse accepts a cached digest without depsolving.
	// Cache misses still build online. RebuildBuilder overrides this policy.
	// +kubebuilder:validation:Enum=validate;reuse
	// +kubebuilder:default=validate
	// +optional
	BuilderCachePolicy string `json:"builderCachePolicy,omitempty"`

	// InputFilesServer indicates if an upload server should be created for local file references
	// When true, the build waits in "Uploading" phase until files are uploaded
	InputFilesServer bool `json:"inputFilesServer,omitempty"`

	// ContainerRef is the reference to an existing bootc container image
	// Required when mode=disk to create a disk image from an existing container
	ContainerRef string `json:"containerRef,omitempty"`

	// CustomDefs are custom environment variable definitions for the build
	CustomDefs []string `json:"customDefs,omitempty"`

	// AIBExtraArgs are extra arguments to pass to automotive-image-builder
	AIBExtraArgs []string `json:"aibExtraArgs,omitempty"`

	// OCIRepoImages are OCI image references containing RPM repositories.
	// Each image is mounted as a read-only volume via ImageVolumeSource in the build pod,
	// providing RPM repos at file:///extra-repos/oci-repo-N paths.
	// +kubebuilder:validation:MaxItems=1
	// +optional
	OCIRepoImages []string `json:"ociRepoImages,omitempty"`

	// RootPassword is a hashed root password passed to AIB's --root-password flag.
	// See crypt(5) for supported hash formats.
	RootPassword string `json:"rootPassword,omitempty"`
}

const (
	// ArtifactNamePattern keeps an artifact name to one path segment that
	// cannot be read as a flag or a hidden file. The ExportSpec.ArtifactName
	// markers repeat it and ArtifactNameMaxLength as literals; a test checks the CRD.
	ArtifactNamePattern = `^[A-Za-z0-9][A-Za-z0-9._@-]*$`
	// ArtifactNameMaxLength leaves room for format and compression extensions
	// within a 255-byte file name.
	ArtifactNameMaxLength = 200
)

// ExportSpec defines the configuration for exporting build artifacts
type ExportSpec struct {
	// Format specifies the disk image output format (e.g., raw, qcow2, simg, or any AIB-supported format).
	// When omitted, the controller resolves the format from the aib-target-defaults ConfigMap,
	// falling back to qcow2 if no target default is configured.
	Format string `json:"format,omitempty"`

	// Compression specifies the compression algorithm for artifacts
	// +kubebuilder:validation:Enum=gzip;xz
	// +kubebuilder:default=gzip
	Compression string `json:"compression,omitempty"`

	// ArtifactName is the base file name of the exported disk artifact, without
	// format or compression extensions. Defaults to "<distro>-<target>".
	// Builds that share an explicit S3 prefix and artifact name overwrite each
	// other's uploads.
	// +kubebuilder:validation:MaxLength=200
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._@-]*$`
	// +optional
	ArtifactName string `json:"artifactName,omitempty"`

	// BuildDiskImage indicates whether to build a disk image from the bootc container
	BuildDiskImage bool `json:"buildDiskImage,omitempty"`

	// Container is the OCI registry URL to push the bootc container image
	Container string `json:"container,omitempty"`

	// UseServiceAccountAuth indicates the build should authenticate to the registry
	// using a service account token instead of explicit credentials
	UseServiceAccountAuth bool `json:"useServiceAccountAuth,omitempty"`

	// Disk contains configuration for disk image export
	Disk *DiskExport `json:"disk,omitempty"`
}

// DiskExport defines where to export the disk image
// Currently supports OCI registries and S3-compatible storage
type DiskExport struct {
	// OCI is the registry URL to push the disk image as an OCI artifact
	OCI string `json:"oci,omitempty"`

	// S3 contains configuration for pushing to S3-compatible storage
	S3 *S3Export `json:"s3,omitempty"`

	// Future storage options:
	// PVC *PVCExport `json:"pvc,omitempty"`
}

// S3Export defines S3 storage configuration
type S3Export struct {
	// Bucket is the S3 bucket name
	// +kubebuilder:validation:Required
	Bucket string `json:"bucket"`

	// Prefix is the S3 key prefix (path within bucket)
	// Defaults to "builds/<build-name>" if not specified
	// +optional
	Prefix string `json:"prefix,omitempty"`

	// Endpoint is the S3 endpoint URL (for MinIO, Ceph, etc.)
	// Leave empty for AWS S3
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// Region is the S3 region
	// +kubebuilder:default="us-east-1"
	// +optional
	Region string `json:"region,omitempty"`

	// CredentialsSecret is the name of a secret containing AWS credentials
	// Should have keys: access-key-id, secret-access-key
	// If not provided, the build pod will use IAM role or environment credentials, allows users to grant write access
	// to the operator AWS IAM User + Role, instead of providing credentials with every request.
	// +optional
	CredentialsSecret string `json:"credentialsSecret,omitempty"`

	// InsecureSkipTLSVerify disables TLS certificate verification for the S3 endpoint.
	// Only relevant when Endpoint is set. When false (default), the operator's
	// trusted CA bundle is used to verify the endpoint certificate.
	// +optional
	InsecureSkipTLSVerify bool `json:"insecureSkipTLSVerify,omitempty"`
}

// BuildCost records resources consumed by the build step. A field is absent
// when the step could not measure it, which is distinct from zero.
// Measurements remain available if a later push or flash stage fails.
// Consumers must also check Phase for the overall build outcome.
type BuildCost struct {
	// ArtifactBytes is the compressed size of the exported artifact as published:
	// the disk image when one was built, otherwise the container image. It is
	// not the number of bytes written to a device.
	// +kubebuilder:validation:Minimum=0
	// +optional
	ArtifactBytes *int64 `json:"artifactBytes,omitempty"`
	// DownloadedBytes is the number of bytes the build pod received over the network.
	// +kubebuilder:validation:Minimum=0
	// +optional
	DownloadedBytes *int64 `json:"downloadedBytes,omitempty"`
	// PeakWorkspaceBytes is the peak used space on the build workspace volume.
	// +kubebuilder:validation:Minimum=0
	// +optional
	PeakWorkspaceBytes *int64 `json:"peakWorkspaceBytes,omitempty"`
}

// SeedResult is what became of the shared osbuild seed for a build's distro,
// architecture, kind of build and AIB image.
// +kubebuilder:validation:Enum=Unavailable;Offered;Hit;Miss
type SeedResult string

const (
	// SeedUnavailable means no seed is published for the build's tag, or only
	// one that has expired, so the build started from an empty osbuild store.
	SeedUnavailable SeedResult = "Unavailable"
	// SeedOffered means the build was given the seed and has not reported what
	// osbuild did with it: it is running, or it failed before osbuild ran.
	SeedOffered SeedResult = "Offered"
	// SeedHit means the seed held the build's build root, the tree of its
	// osbuild manifest's build pipeline, so osbuild reused it.
	SeedHit SeedResult = "Hit"
	// SeedMiss means the seed held no build root for the build's manifest.
	SeedMiss SeedResult = "Miss"
)

// BuildSeedStatus records the shared osbuild seed a build was offered.
type BuildSeedStatus struct {
	// Tag is the seed's tag in the aib-seed ImageStream: the build's distro,
	// architecture, kind of build and AIB image.
	Tag string `json:"tag"`
	// Image is the digest reference of the seed the build was given. It is
	// empty when no seed was published for Tag or it had expired.
	// +optional
	Image  string     `json:"image,omitempty"`
	Result SeedResult `json:"result"`
	// Publication records whether the build published its build root to
	// Tag. It is absent while the build runs, when the seed held the build
	// root, and when the build failed before its image was built.
	// +optional
	Publication *SeedPublication `json:"publication,omitempty"`
}

// SeedPublicationResult is what a build did, once its image was built, with
// the build root its seed lacked: published it to the seed's tag or, if not,
// why not.
// +kubebuilder:validation:Enum=Published;AlreadyPublished;Private;Failed
type SeedPublicationResult string

const (
	// SeedPublished means the build added its build root to the tag's seed.
	SeedPublished SeedPublicationResult = "Published"
	// SeedAlreadyPublished means another build published the same build root
	// to the tag while this one ran.
	SeedAlreadyPublished SeedPublicationResult = "AlreadyPublished"
	// SeedPrivate means the build root holds a package from outside the
	// distro's and target's repositories and the mirrors the OperatorConfig
	// shares, or one that needs credentials, so it is not shared. Packages of
	// the image alone do not count.
	SeedPrivate SeedPublicationResult = "Private"
	// SeedPublishFailed means the build could not publish its build root. The
	// image was built all the same.
	SeedPublishFailed SeedPublicationResult = "Failed"
)

// SeedPublication records whether a build published its build root.
type SeedPublication struct {
	Result SeedPublicationResult `json:"result"`
	// Image is the digest reference of the seed the build published. It is
	// set only when Result is Published.
	// +optional
	Image string `json:"image,omitempty"`
	// Message explains why the build did not publish: the file its build
	// root holds, or what failed.
	// +optional
	Message string `json:"message,omitempty"`
}

// ImageBuildStatus defines the observed state of ImageBuild
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.terminalResult) || has(self.terminalResult)",message="terminal result cannot be removed"
type ImageBuildStatus struct {
	// SourceTaskRunName identifies the source preparation execution.
	// +optional
	SourceTaskRunName string `json:"sourceTaskRunName,omitempty"`
	// DiscoveredCommit pins the revision found before the workspace PVC is used.
	// +optional
	DiscoveredCommit string `json:"discoveredCommit,omitempty"`
	// DiscoveredTarget is the manifest target found at DiscoveredCommit.
	// +optional
	DiscoveredTarget string `json:"discoveredTarget,omitempty"`
	// SourceCommit pins the checkout for this build and any execution retries.
	// +optional
	SourceCommit string `json:"sourceCommit,omitempty"`

	// +kubebuilder:validation:MaxItems=64
	// +optional
	Artifacts []ArtifactStatus `json:"artifacts,omitempty"`
	// +optional
	Flash *FlashOutcomeStatus `json:"flash,omitempty"`
	// +optional
	TerminalResult *BuildTerminalResult `json:"terminalResult,omitempty"`
	// Cost records what the build step consumed, even if a later push or flash
	// stage fails. Check Phase for the overall build outcome.
	// +optional
	Cost *BuildCost `json:"cost,omitempty"`
	// Seed records the shared osbuild seed the build was offered, what
	// osbuild did with it and whether the build published its own build
	// root. It is absent for builds no seed applies to:
	// secure, reproducible, disk and lockfile-only builds, and builds with a
	// workspace cache or restored sources. A build that ran without the shared
	// build cache because its ImageStream could not be read or created has none
	// either.
	// +optional
	Seed *BuildSeedStatus `json:"seed,omitempty"`
	// ObservedGeneration is the most recent generation observed by the controller.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Phase represents the current phase of the build
	// +kubebuilder:validation:Enum=Pending;Uploading;Building;Completed;Failed;Cancelled;Expired
	Phase string `json:"phase,omitempty"`

	// StartTime is when the build started
	StartTime *metav1.Time `json:"startTime,omitempty"`

	// CompletionTime is when the build finished
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`

	// Message provides more detail about the current phase
	Message string `json:"message,omitempty"`

	// PVCName is the name of the PVC where the artifact is stored
	PVCName string `json:"pvcName,omitempty"`

	// PipelineRunName is the name of the active PipelineRun for this build
	PipelineRunName string `json:"pipelineRunName,omitempty"`

	// Conditions represent the latest available observations of the ImageBuild's state
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ─── Provenance ───

	// AIBImageUsed is the automotive-image-builder container image that was used for the build
	// +optional
	AIBImageUsed string `json:"aibImageUsed,omitempty"`

	// BuilderImageUsed is the osbuild builder container image that was used for the build
	// This is particularly useful for bootc builds where the builder may be auto-generated
	// +optional
	BuilderImageUsed string `json:"builderImageUsed,omitempty"`

	// OCIRepoImagesUsed contains the RPM repository references used for the build.
	// Node-reported image references replace the spec references when available.
	// +optional
	OCIRepoImagesUsed []string `json:"ociRepoImagesUsed,omitempty"`

	// LeaseID is the Jumpstarter lease ID acquired during flash
	// +optional
	LeaseID string `json:"leaseId,omitempty"`

	// ExpiresAt is when this build will transition to the Expired phase
	// and have its associated resources cleaned up. The ImageBuild CR itself
	// is preserved. Nil if expiry is disabled (TTL "0", no-expire annotation,
	// or workspace build).
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// PreviousPhase is the phase the build was in before transitioning to Expired.
	// Used to determine whether an expired build originally succeeded or failed.
	// +optional
	PreviousPhase string `json:"previousPhase,omitempty"`

	// ResolvedExportFormat is the export format resolved at build creation time.
	// Persisted so the push task uses the same format even if the
	// aib-target-defaults ConfigMap changes between build and push.
	// +optional
	ResolvedExportFormat string `json:"resolvedExportFormat,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// Keep this rule on ImageBuild: optional spec/aib removal must not bypass it,
// while ScheduledImageBuild templates that reuse ImageBuildSpec stay editable.
// +kubebuilder:validation:XValidation:rule="(has(self.spec) && has(self.spec.aib) && has(self.spec.aib.gitSource)) == (has(oldSelf.spec) && has(oldSelf.spec.aib) && has(oldSelf.spec.aib.gitSource)) && (!(has(self.spec) && has(self.spec.aib) && has(self.spec.aib.gitSource)) || self.spec.aib.gitSource == oldSelf.spec.aib.gitSource)",message="gitSource is immutable"

// ImageBuild is the Schema for the imagebuilds API
type ImageBuild struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ImageBuildSpec   `json:"spec,omitempty"`
	Status ImageBuildStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ImageBuildList contains a list of ImageBuild
type ImageBuildList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ImageBuild `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ImageBuild{}, &ImageBuildList{})
}

// ─── Helper methods for safe access to nested fields ───

// GetDistro returns the distro from AIB spec, or empty string if not set
func (s *ImageBuildSpec) GetDistro() string {
	if s.AIB != nil {
		return s.AIB.Distro
	}
	return ""
}

// GetTarget returns the target from AIB spec, or empty string if not set
func (s *ImageBuildSpec) GetTarget() string {
	if s.AIB != nil {
		return s.AIB.Target
	}
	return ""
}

// GetMode returns the mode from AIB spec, or "package" as default
func (s *ImageBuildSpec) GetMode() string {
	if s.AIB != nil && s.AIB.Mode != "" {
		return s.AIB.Mode
	}
	return "package"
}

// GetManifest returns the inline manifest YAML content from AIB spec
func (s *ImageBuildSpec) GetManifest() string {
	if s.AIB != nil {
		return s.AIB.Manifest
	}
	return ""
}

func (s *ImageBuildSpec) GetResolveOnly() bool {
	return s.AIB != nil && s.AIB.ResolveOnly
}

func (s *ImageBuildSpec) GetLockfile() string {
	if s.AIB != nil {
		return s.AIB.Lockfile
	}
	return ""
}

// GetManifestFileName returns the manifest filename from AIB spec
func (s *ImageBuildSpec) GetManifestFileName() string {
	if s.AIB != nil {
		return s.AIB.ManifestFileName
	}
	return ""
}

// GetAIBImage returns the AIB container image from AIB spec
func (s *ImageBuildSpec) GetAIBImage() string {
	if s.AIB != nil {
		return s.AIB.Image
	}
	return ""
}

// GetBuilderImage returns the builder image from AIB spec
func (s *ImageBuildSpec) GetBuilderImage() string {
	if s.AIB != nil {
		return s.AIB.BuilderImage
	}
	return ""
}

// GetInputFilesServer returns whether input files server is enabled
func (s *ImageBuildSpec) GetInputFilesServer() bool {
	if s.AIB != nil {
		return s.AIB.InputFilesServer
	}
	return false
}

// GetContainerRef returns the container reference from AIB spec
func (s *ImageBuildSpec) GetContainerRef() string {
	if s.AIB != nil {
		return s.AIB.ContainerRef
	}
	return ""
}

// GetCustomDefs returns the custom environment variable definitions from AIB spec
func (s *ImageBuildSpec) GetCustomDefs() []string {
	if s.AIB != nil {
		return s.AIB.CustomDefs
	}
	return nil
}

// GetOCIRepoImages returns the OCI image references for RPM repo volumes
func (s *ImageBuildSpec) GetOCIRepoImages() []string {
	if s.AIB != nil {
		return s.AIB.OCIRepoImages
	}
	return nil
}

// GetAIBExtraArgs returns extra arguments to pass to automotive-image-builder
func (s *ImageBuildSpec) GetAIBExtraArgs() []string {
	if s.AIB != nil {
		return s.AIB.AIBExtraArgs
	}
	return nil
}

// GetRootPassword returns the root password value from AIB spec
func (s *ImageBuildSpec) GetRootPassword() string {
	if s.AIB != nil {
		return s.AIB.RootPassword
	}
	return ""
}

// GetExportFormat returns the export format, or "qcow2" as default
func (s *ImageBuildSpec) GetExportFormat() string {
	if s.Export != nil && s.Export.Format != "" {
		return s.Export.Format
	}
	return "qcow2"
}

// GetCompression returns the compression algorithm, or "gzip" as default
func (s *ImageBuildSpec) GetCompression() string {
	if s.Export != nil && s.Export.Compression != "" {
		return s.Export.Compression
	}
	return "gzip"
}

// GetArtifactName returns the disk artifact base name, or "" for the default
func (s *ImageBuildSpec) GetArtifactName() string {
	if s.Export != nil {
		return s.Export.ArtifactName
	}
	return ""
}

// GetBuildDiskImage returns whether to build a disk image
func (s *ImageBuildSpec) GetBuildDiskImage() bool {
	if s.Export != nil {
		return s.Export.BuildDiskImage
	}
	return false
}

// GetContainerPush returns the container push URL from Export spec
func (s *ImageBuildSpec) GetContainerPush() string {
	if s.Export != nil {
		return s.Export.Container
	}
	return ""
}

// GetPushSecretRef returns the push secret reference for docker config auth
func (s *ImageBuildSpec) GetPushSecretRef() string {
	return s.PushSecretRef
}

// GetExportOCI returns the disk OCI export URL
func (s *ImageBuildSpec) GetExportOCI() string {
	if s.Export != nil && s.Export.Disk != nil {
		return s.Export.Disk.OCI
	}
	return ""
}

// GetS3Bucket returns the S3 bucket name for artifact push
func (s *ImageBuildSpec) GetS3Bucket() string {
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil {
		return s.Export.Disk.S3.Bucket
	}
	return ""
}

// GetS3Prefix returns the S3 key prefix for artifact push
func (s *ImageBuildSpec) GetS3Prefix() string {
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil {
		return s.Export.Disk.S3.Prefix
	}
	return ""
}

// GetS3Endpoint returns the S3 endpoint URL for artifact push
func (s *ImageBuildSpec) GetS3Endpoint() string {
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil {
		return s.Export.Disk.S3.Endpoint
	}
	return ""
}

// GetS3Region returns the S3 region for artifact push
func (s *ImageBuildSpec) GetS3Region() string {
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil {
		return s.Export.Disk.S3.Region
	}
	return "us-east-1" // default region
}

// GetS3CredentialsSecret returns the S3 credentials secret name
func (s *ImageBuildSpec) GetS3CredentialsSecret() string {
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil {
		return s.Export.Disk.S3.CredentialsSecret
	}
	return ""
}

// GetS3InsecureSkipTLSVerify returns whether TLS verification should be skipped for the S3 endpoint
func (s *ImageBuildSpec) GetS3InsecureSkipTLSVerify() bool {
	return s.Export != nil && s.Export.Disk != nil && s.Export.Disk.S3 != nil && s.Export.Disk.S3.InsecureSkipTLSVerify
}

// GetUseServiceAccountAuth returns whether service account auth is enabled for registry push
func (s *ImageBuildSpec) GetUseServiceAccountAuth() bool {
	return s.Export != nil && s.Export.UseServiceAccountAuth
}

// HasDiskExport returns true if any disk export is configured
// Includes backward compatibility for legacy ImageBuilds
func (s *ImageBuildSpec) HasDiskExport() bool {
	// New structure: check export.disk.oci
	if s.Export != nil && s.Export.Disk != nil && s.Export.Disk.OCI != "" {
		return true
	}

	// Legacy compatibility: if this appears to be an old ImageBuild structure,
	// assume disk export is wanted (old behavior was to always export)
	// We detect old structure by checking if Export is nil but other top-level fields exist
	if s.Export == nil && s.AIB == nil {
		// This appears to be a legacy flat structure ImageBuild
		return true
	}

	return false
}

// GetLegacyExportURL attempts to determine the export URL for legacy ImageBuilds
// This is a temporary compatibility function
func (s *ImageBuildSpec) GetLegacyExportURL() string {
	// For legacy builds, we don't have access to the old Publishers field anymore
	// since we removed it from the type. The best we can do is provide a reasonable default
	// or require the user to update their ImageBuild to the new structure.

	// If this is a new structure build, use the proper export URL
	if url := s.GetExportOCI(); url != "" {
		return url
	}

	// For legacy builds, we need the user to migrate to the new structure
	// Return empty string to force an error that guides them to update
	return ""
}

// IsFlashEnabled returns true if flash is configured
func (s *ImageBuildSpec) IsFlashEnabled() bool {
	return s.Flash != nil && s.Flash.ClientConfigSecretRef != ""
}

// GetFlashClientConfigSecretRef returns the flash client config secret reference
func (s *ImageBuildSpec) GetFlashClientConfigSecretRef() string {
	if s.Flash != nil {
		return s.Flash.ClientConfigSecretRef
	}
	return ""
}

// GetBuilderCachePolicy returns the automatic helper freshness policy.
func (s *ImageBuildSpec) GetBuilderCachePolicy() string {
	if s.AIB != nil && s.AIB.BuilderCachePolicy != "" {
		return s.AIB.BuilderCachePolicy
	}
	return "validate"
}

// GetRebuildBuilder returns whether the builder image should be forcibly rebuilt
func (s *ImageBuildSpec) GetRebuildBuilder() bool {
	if s.AIB != nil {
		return s.AIB.RebuildBuilder
	}
	return false
}

// GetFlashExporterSelector returns the user-specified exporter selector override, or empty string
func (s *ImageBuildSpec) GetFlashExporterSelector() string {
	if s.Flash != nil {
		return s.Flash.ExporterSelector
	}
	return ""
}

// GetFlashExporterName returns the named Jumpstarter exporter/device, or empty string
func (s *ImageBuildSpec) GetFlashExporterName() string {
	if s.Flash != nil {
		return s.Flash.ExporterName
	}
	return ""
}

// GetFlashCmd returns the user-specified flash command override, or empty string
func (s *ImageBuildSpec) GetFlashCmd() string {
	if s.Flash != nil {
		return s.Flash.FlashCmd
	}
	return ""
}

// GetFlashLeaseDuration returns the flash lease duration, or default
func (s *ImageBuildSpec) GetFlashLeaseDuration() string {
	if s.Flash != nil && s.Flash.LeaseDuration != "" {
		return s.Flash.LeaseDuration
	}
	return DefaultFlashLeaseDuration
}

// GetFlashLeaseName returns the user-provided lease name, or empty string
func (s *ImageBuildSpec) GetFlashLeaseName() string {
	if s.Flash != nil {
		return s.Flash.LeaseName
	}
	return ""
}

// GetFlashLeaseTags returns the user-provided lease tags, or empty string
func (s *ImageBuildSpec) GetFlashLeaseTags() string {
	if s.Flash != nil {
		return s.Flash.LeaseTags
	}
	return ""
}

// GetTTL returns the per-build TTL string, or empty if not set
func (s *ImageBuildSpec) GetTTL() string {
	return s.TTL
}
