package buildcontract

import (
	"fmt"
	"strings"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

// ValidBuilderCachePolicy accepts the default or a supported helper cache policy.
func ValidBuilderCachePolicy(policy string) bool {
	switch policy {
	case "", "validate", "reuse":
		return true
	default:
		return false
	}
}

// Distro represents the OS distribution to build (e.g., cs9, autosd10-sig).
type Distro string

// Target represents the hardware target platform (e.g., qemu, raspberry-pi).
type Target string

// Architecture represents the CPU architecture (e.g., amd64, arm64).
type Architecture string

// ExportFormat represents the disk image format (e.g., qcow2, raw, simg).
type ExportFormat string

// Compression represents the artifact compression algorithm.
type Compression string

// Mode represents the build mode (bootc, image, package, or disk).
type Mode string

// Supported CPU architectures.
const (
	ArchAMD64 Architecture = "amd64"
	ArchARM64 Architecture = "arm64"
)

// Supported compression algorithms for build artifacts.
const (
	CompressionGzip Compression = "gzip"
	CompressionXZ   Compression = "xz"
)

const (
	// ModeBootc creates immutable, container-based OS images using bootc (default)
	ModeBootc Mode = "bootc"
	// ModeImage creates traditional ostree-based disk images
	ModeImage Mode = "image"
	// ModePackage creates traditional, mutable, package-based disk images
	ModePackage Mode = "package"
	// ModeDisk creates a disk image from an existing bootc container
	ModeDisk Mode = "disk"
)

// IsValid checks if a string value is non-empty after trimming whitespace
func IsValid(s string) bool {
	return strings.TrimSpace(s) != ""
}

// IsValid returns true if the distro value is non-empty.
func (d Distro) IsValid() bool { return IsValid(string(d)) }

// IsValid returns true if the target value is non-empty.
func (t Target) IsValid() bool { return IsValid(string(t)) }

// Normalize maps Linux-convention architecture names to Kubernetes/OCI names.
func (a Architecture) Normalize() Architecture {
	switch strings.ToLower(strings.TrimSpace(string(a))) {
	case "x86_64", "amd64":
		return ArchAMD64
	case "aarch64", "arm64":
		return ArchARM64
	default:
		return a
	}
}

// IsValid returns true if the architecture is a supported value.
func (a Architecture) IsValid() bool {
	switch a {
	case ArchAMD64, ArchARM64:
		return true
	}
	return false
}

// IsValid returns true if the export format value is non-empty.
func (e ExportFormat) IsValid() bool { return IsValid(string(e)) }

// IsValid returns true if the compression value is a supported algorithm.
func (c Compression) IsValid() bool {
	switch c {
	case CompressionGzip, CompressionXZ:
		return true
	}
	return false
}

// IsValid returns true if the mode value is non-empty.
func (m Mode) IsValid() bool { return IsValid(string(m)) }

// IsBootc returns true if this is bootc mode
func (m Mode) IsBootc() bool {
	return m == ModeBootc
}

// IsTraditional returns true if this is a traditional (non-bootc) mode
func (m Mode) IsTraditional() bool {
	return m == ModeImage || m == ModePackage
}

// ParseDistro parses a distro string and validates it.
func ParseDistro(s string) (Distro, error) {
	d := Distro(s)
	if !d.IsValid() {
		return "", fmt.Errorf("distro cannot be empty")
	}
	return d, nil
}

// ParseTarget parses a target string and validates it.
func ParseTarget(s string) (Target, error) {
	t := Target(s)
	if !t.IsValid() {
		return "", fmt.Errorf("target cannot be empty")
	}
	return t, nil
}

// ParseArchitecture parses an architecture string and validates it.
func ParseArchitecture(s string) (Architecture, error) {
	a := Architecture(s)
	if !a.IsValid() {
		return "", fmt.Errorf("architecture cannot be empty")
	}
	return a, nil
}

// ParseExportFormat parses an export format string and validates it.
func ParseExportFormat(s string) (ExportFormat, error) {
	e := ExportFormat(s)
	if !e.IsValid() {
		return "", fmt.Errorf("exportFormat cannot be empty")
	}
	return e, nil
}

// ParseMode parses a mode string, defaulting to bootc if empty.
func ParseMode(s string) (Mode, error) {
	m := Mode(s)
	if !m.IsValid() {
		// Default to bootc if not specified
		return ModeBootc, nil
	}
	return m, nil
}

// BuildRequest is the payload to create a build via the REST API
type BuildRequest struct {
	GitSource        *automotivev1alpha1.GitSource `json:"gitSource,omitempty"`
	ExternalID       string                        `json:"externalId,omitempty"`
	Callback         *BuildCallback                `json:"callback,omitempty"`
	Name             string                        `json:"name"`
	Manifest         string                        `json:"manifest,omitempty"`
	ResolveOnly      bool                          `json:"resolveOnly,omitempty"`
	Lockfile         string                        `json:"lockfile,omitempty"`
	ManifestFileName string                        `json:"manifestFileName,omitempty"`
	// ContainerRef is for disk mode: existing container to convert
	ContainerRef           string               `json:"containerRef,omitempty"`
	Distro                 Distro               `json:"distro"`
	Target                 Target               `json:"target"`
	Architecture           Architecture         `json:"architecture"`
	ArchitectureFallback   Architecture         `json:"architectureFallback,omitempty"`
	ExportFormat           ExportFormat         `json:"exportFormat"`
	Mode                   Mode                 `json:"mode"`
	AutomotiveImageBuilder string               `json:"automotiveImageBuilder"`
	StorageClass           string               `json:"storageClass"`
	CustomDefs             []string             `json:"customDefs"`
	AIBExtraArgs           []string             `json:"aibExtraArgs"`
	RootPassword           string               `json:"rootPassword,omitempty"`
	ExtraRepos             []string             `json:"extraRepos,omitempty"`         // workspace-name:/path pairs
	OCIRepoImages          []string             `json:"ociRepoImages,omitempty"`      // OCI image refs containing RPM repos
	LocalRepo              bool                 `json:"localRepo,omitempty"`          // prefer OCI repo over network repos (priority=1)
	LocalWorkspaceRepo     string               `json:"localWorkspaceRepo,omitempty"` // workspace-name:/path repo preferred over network repos (priority=1)
	Workspace              string               `json:"workspace,omitempty"`          // workspace name for build caching; --flash reuses its lease when it fits
	Compression            Compression          `json:"compression,omitempty"`
	ArtifactName           string               `json:"artifactName,omitempty"` // disk artifact base name (default: <distro>-<target>)
	RegistryCredentials    *RegistryCredentials `json:"registryCredentials,omitempty"`
	PushRepository         string               `json:"pushRepository,omitempty"`

	ContainerPush      string `json:"containerPush,omitempty"`      // Registry URL to push bootc container
	BuildDiskImage     bool   `json:"buildDiskImage,omitempty"`     // Build disk image from bootc container
	ExportOCI          string `json:"exportOci,omitempty"`          // Registry URL to push disk as OCI artifact
	BuilderImage       string `json:"builderImage,omitempty"`       // Custom builder image
	RebuildBuilder     bool   `json:"rebuildBuilder,omitempty"`     // Force rebuild of bootc builder image
	BuilderCachePolicy string `json:"builderCachePolicy,omitempty"` // validate (default) or reuse cached helpers without depsolving
	HasLocalFiles      bool   `json:"hasLocalFiles,omitempty"`      // Client has local files to upload (source_path/source_glob)

	// Internal registry push configuration (not supported by secure builds because
	// the registry cannot publish their required OCI referrers).
	UseInternalRegistry       bool   `json:"useInternalRegistry,omitempty"`       // Push to OpenShift internal registry
	InternalRegistryImageName string `json:"internalRegistryImageName,omitempty"` // Override image name (default: build name)
	InternalRegistryTag       string `json:"internalRegistryTag,omitempty"`       // Tag for internal registry image (default: "bootc" for bootc mode, "disk" for disk/traditional mode)

	// Secure build: pin Tekton tasks and locked inputs, then assemble without network.
	// Task bundle signature verification depends on OperatorConfig.taskBundleVerify.
	SecureBuild bool `json:"secureBuild,omitempty"`

	// TaskBundleRef overrides OperatorConfig's taskBundleRef (for reproducible rebuilds)
	TaskBundleRef string `json:"taskBundleRef,omitempty"`

	// Reproducible saves RPMs, AIB manifest and lockfile, and task bundle ref as OCI referrers
	Reproducible bool `json:"reproducible,omitempty"`

	// RestoreSourcesRef is an OCI image reference whose archived sources will be
	// restored into the build's osbuild store before building.
	RestoreSourcesRef string `json:"restoreSourcesRef,omitempty"`

	// TTL is the time-to-live for the build. Empty uses server default, "0" disables expiry.
	TTL string `json:"ttl,omitempty"`

	// Flash configuration for Jumpstarter device flashing after build
	FlashEnabled          bool   `json:"flashEnabled,omitempty"`          // Enable flashing after build
	FlashClientConfig     string `json:"flashClientConfig,omitempty"`     // Base64-encoded Jumpstarter client config
	FlashLeaseDuration    string `json:"flashLeaseDuration,omitempty"`    // Lease duration in HH:MM:SS format
	FlashLeaseName        string `json:"flashLeaseName,omitempty"`        // Existing lease name (mutually exclusive with FlashLeaseDuration)
	FlashCmd              string `json:"flashCmd,omitempty"`              // Override flash command from OperatorConfig
	FlashExporterSelector string `json:"flashExporterSelector,omitempty"` // Override exporter selector from OperatorConfig
	FlashExporterName     string `json:"flashExporterName,omitempty"`     // Target a specific Jumpstarter exporter by name (jmp create lease -n)
	FlashLeaseTags        string `json:"flashLeaseTags,omitempty"`        // Additional lease tags (comma-separated key=value)

	// S3 configuration for pushing disk artifacts to S3-compatible storage
	S3Bucket                string         `json:"s3Bucket,omitempty"`                // S3 bucket name
	S3Prefix                string         `json:"s3Prefix,omitempty"`                // S3 key prefix (path within bucket)
	S3Endpoint              string         `json:"s3Endpoint,omitempty"`              // S3 endpoint URL (for MinIO/Ceph, empty for AWS)
	S3Region                string         `json:"s3Region,omitempty"`                // S3 region (default: us-east-1)
	S3Credentials           *S3Credentials `json:"s3Credentials,omitempty"`           // S3 access credentials (creates new secret)
	S3CredentialsSecretName string         `json:"s3CredentialsSecretName,omitempty"` // Use existing K8s secret (alternative to s3Credentials)
	S3InsecureSkipTLSVerify bool           `json:"s3InsecureSkipTLSVerify,omitempty"` // Skip TLS verification for S3 endpoint
}

// RegistryCredentials contains authentication details for container registries.
type RegistryCredentials struct {
	Enabled      bool   `json:"enabled"`
	AuthType     string `json:"authType"`
	RegistryURL  string `json:"registryUrl"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	Token        string `json:"token"`
	DockerConfig string `json:"dockerConfig"`
}

// S3Credentials contains S3 authentication details
type S3Credentials struct {
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
}

// JumpstarterInfo contains information about Jumpstarter device flashing availability
type JumpstarterInfo struct {
	// Available indicates if Jumpstarter is installed in the cluster
	Available bool `json:"available"`
	// ExporterSelector is the label selector for matching Jumpstarter exporters for this build's target
	ExporterSelector string `json:"exporterSelector,omitempty"`
	// ExporterName is the specific Jumpstarter exporter/device targeted for flash
	ExporterName string `json:"exporterName,omitempty"`
	// FlashCmd is the command for flashing the device
	FlashCmd string `json:"flashCmd,omitempty"`
	// LeaseID is the Jumpstarter lease ID acquired during flash
	LeaseID string `json:"leaseId,omitempty"`
}

// FlashRequest is the payload to flash an image via Jumpstarter
type FlashRequest struct {
	ExternalID string         `json:"externalId,omitempty"`
	Callback   *BuildCallback `json:"callback,omitempty"`
	// Name is the flash job name (auto-generated if omitted)
	Name string `json:"name"`
	// ImageRef is the OCI registry reference of the disk image to flash
	ImageRef string `json:"imageRef,omitempty"`
	// CatalogImage is a CatalogImage resource name. When set, the API resolves
	// it to a digest-pinned registry URL and overwrites ImageRef.
	CatalogImage string `json:"catalogImage,omitempty"`
	// Target is the target platform for exporter lookup from OperatorConfig
	Target string `json:"target,omitempty"`
	// ExporterSelector is the direct label selector for Jumpstarter exporters (alternative to Target)
	ExporterSelector string `json:"exporterSelector,omitempty"`
	// ExporterName targets a specific Jumpstarter exporter/device by name
	// (jmp create lease -n); it needs no target or selector.
	ExporterName string `json:"exporterName,omitempty"`
	// FlashCmd is the command template for flashing (optional, can come from OperatorConfig)
	FlashCmd string `json:"flashCmd,omitempty"`
	// ClientConfig is the base64-encoded Jumpstarter client config file content
	ClientConfig string `json:"clientConfig"`
	// LeaseDuration is the Jumpstarter lease duration in HH:MM:SS format (default: "03:00:00")
	LeaseDuration string `json:"leaseDuration,omitempty"`
	// LeaseName is an existing Jumpstarter lease name (mutually exclusive with LeaseDuration)
	LeaseName string `json:"leaseName,omitempty"`
	// LeaseTags are additional key=value tags for the lease (comma-separated)
	LeaseTags string `json:"leaseTags,omitempty"`
	// RegistryCredentials contains OCI registry auth for pulling the flash image on the exporter
	RegistryCredentials *RegistryCredentials `json:"registryCredentials,omitempty"`
}

// FlashResponse is returned by flash operations
type FlashResponse struct {
	ExternalID     string              `json:"externalId,omitempty"`
	Notification   *NotificationStatus `json:"notification,omitempty"`
	Name           string              `json:"name"`
	Phase          string              `json:"phase"`
	Message        string              `json:"message"`
	RequestedBy    string              `json:"requestedBy,omitempty"`
	StartTime      string              `json:"startTime,omitempty"`
	CompletionTime string              `json:"completionTime,omitempty"`
	TaskRunName    string              `json:"taskRunName,omitempty"`
	LeaseID        string              `json:"leaseId,omitempty"`
}

// FlashListItem represents a flash TaskRun in the list API
type FlashListItem struct {
	ExternalID     string              `json:"externalId,omitempty"`
	Notification   *NotificationStatus `json:"notification,omitempty"`
	Name           string              `json:"name"`
	Phase          string              `json:"phase"`
	Message        string              `json:"message"`
	RequestedBy    string              `json:"requestedBy,omitempty"`
	CreatedAt      string              `json:"createdAt"`
	CompletionTime string              `json:"completionTime,omitempty"`
}

// BuildResponse is returned by POST and GET build operations
type BuildResponse struct {
	GitSource          *automotivev1alpha1.GitSource `json:"gitSource,omitempty"`
	SourceCommit       string                        `json:"sourceCommit,omitempty"`
	ArchitectureSource string                        `json:"architectureSource,omitempty"`
	ExternalID         string                        `json:"externalId,omitempty"`
	Artifacts          []ArtifactStatus              `json:"artifacts,omitempty"`
	Flash              *FlashOutcomeStatus           `json:"flash,omitempty"`
	Cost               *BuildCost                    `json:"cost,omitempty"`
	Notification       *NotificationStatus           `json:"notification,omitempty"`
	Name               string                        `json:"name"`
	Phase              string                        `json:"phase"`
	Message            string                        `json:"message"`
	RequestedBy        string                        `json:"requestedBy,omitempty"`
	StartTime          string                        `json:"startTime,omitempty"`
	CompletionTime     string                        `json:"completionTime,omitempty"`
	ContainerImage     string                        `json:"containerImage,omitempty"`
	DiskImage          string                        `json:"diskImage,omitempty"`
	LockfileArtifact   string                        `json:"lockfileArtifact,omitempty"`
	RegistryToken      string                        `json:"registryToken,omitempty"`
	TraceID            string                        `json:"traceId,omitempty"`
	Warning            string                        `json:"warning,omitempty"`
	ExpiresAt          string                        `json:"expiresAt,omitempty"`
	Jumpstarter        *JumpstarterInfo              `json:"jumpstarter,omitempty"`
	Parameters         *BuildParameters              `json:"parameters,omitempty"`
}

// BuildParameters describes the key input parameters that produced an ImageBuild.
type BuildParameters struct {
	Architecture           string `json:"architecture,omitempty"`
	Distro                 string `json:"distro,omitempty"`
	Target                 string `json:"target,omitempty"`
	Mode                   string `json:"mode,omitempty"`
	ExportFormat           string `json:"exportFormat,omitempty"`
	Compression            string `json:"compression,omitempty"`
	StorageClass           string `json:"storageClass,omitempty"`
	AutomotiveImageBuilder string `json:"automotiveImageBuilder,omitempty"`
	BuilderImage           string `json:"builderImage,omitempty"`
	ContainerRef           string `json:"containerRef,omitempty"`
	BuildDiskImage         bool   `json:"buildDiskImage,omitempty"`
	FlashEnabled           bool   `json:"flashEnabled,omitempty"`
	FlashLeaseDuration     string `json:"flashLeaseDuration,omitempty"`
	FlashLeaseName         string `json:"flashLeaseName,omitempty"`
	UseServiceAccountAuth  bool   `json:"useServiceAccountAuth,omitempty"`
}

// TokenResponse is returned by the token endpoint for internal registry builds
type TokenResponse struct {
	Registry  string `json:"registry"`
	Username  string `json:"username"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	Image     string `json:"image"`
}

// BuildListItem represents a build in the list API
type BuildListItem struct {
	ExternalID       string              `json:"externalId,omitempty"`
	Artifacts        []ArtifactStatus    `json:"artifacts,omitempty"`
	Flash            *FlashOutcomeStatus `json:"flash,omitempty"`
	Notification     *NotificationStatus `json:"notification,omitempty"`
	Name             string              `json:"name"`
	Phase            string              `json:"phase"`
	Message          string              `json:"message"`
	RequestedBy      string              `json:"requestedBy,omitempty"`
	CreatedAt        string              `json:"createdAt"`
	StartTime        string              `json:"startTime,omitempty"`
	CompletionTime   string              `json:"completionTime,omitempty"`
	ContainerImage   string              `json:"containerImage,omitempty"`
	DiskImage        string              `json:"diskImage,omitempty"`
	LockfileArtifact string              `json:"lockfileArtifact,omitempty"`
}

// JumpstarterTarget contains flash-specific config for a target (from CRD)
type JumpstarterTarget struct {
	Selector string `json:"selector"`
	FlashCmd string `json:"flashCmd,omitempty"`
}

// TargetDefaults contains build defaults and validation hints for a target (from ConfigMap)
type TargetDefaults struct {
	Architecture          string   `json:"architecture,omitempty"`
	ExtraArgs             []string `json:"extraArgs,omitempty"`
	DefaultFormat         string   `json:"defaultFormat,omitempty"`
	AcceptedFormats       []string `json:"acceptedFormats,omitempty"`
	AcceptedArchitectures []string `json:"acceptedArchitectures,omitempty"`
}

// OperatorConfigResponse returns relevant operator configuration for CLI validation
type OperatorConfigResponse struct {
	// JumpstarterTargets contains flash-specific config per target (from CRD)
	JumpstarterTargets map[string]JumpstarterTarget `json:"jumpstarterTargets,omitempty"`
	// TargetDefaults contains build defaults per target (from ConfigMap)
	TargetDefaults map[string]TargetDefaults `json:"targetDefaults,omitempty"`
	// AutomotiveImageBuilder is the resolved AIB container image (from OperatorConfig or default)
	AutomotiveImageBuilder string `json:"automotiveImageBuilder,omitempty"`
}

// ContainerBuildRequest is the payload to create a container build via the REST API
type ContainerBuildRequest struct {
	// Name is the build identifier (auto-generated if omitted)
	Name string `json:"name"`
	// Output is the target image reference to push to (required)
	Output string `json:"output"`
	// Containerfile is the path within the context (default: "Containerfile")
	Containerfile string `json:"containerfile,omitempty"`
	// Strategy is the Shipwright build strategy name (default: "buildah")
	Strategy string `json:"strategy,omitempty"`
	// BuildArgs are --build-arg KEY=VALUE pairs
	BuildArgs map[string]string `json:"buildArgs,omitempty"`
	// Architecture is the target CPU architecture
	Architecture string `json:"architecture,omitempty"`
	// Timeout is the maximum build duration in minutes (default: 30)
	Timeout int32 `json:"timeout,omitempty"`
	// RegistryCredentials contains push authentication details
	RegistryCredentials *RegistryCredentials `json:"registryCredentials,omitempty"`
	// UseInternalRegistry indicates the build should push to the OpenShift internal registry
	UseInternalRegistry bool `json:"useInternalRegistry,omitempty"`
}

// ContainerBuildResponse is returned by container build operations
type ContainerBuildResponse struct {
	Name           string `json:"name"`
	Phase          string `json:"phase"`
	Message        string `json:"message"`
	RequestedBy    string `json:"requestedBy,omitempty"`
	StartTime      string `json:"startTime,omitempty"`
	CompletionTime string `json:"completionTime,omitempty"`
	OutputImage    string `json:"outputImage,omitempty"`
	ImageDigest    string `json:"imageDigest,omitempty"`
	RegistryToken  string `json:"registryToken,omitempty"`
}

// ContainerBuildListItem represents a container build in the list API
type ContainerBuildListItem struct {
	Name           string `json:"name"`
	Phase          string `json:"phase"`
	Message        string `json:"message"`
	RequestedBy    string `json:"requestedBy,omitempty"`
	CreatedAt      string `json:"createdAt"`
	CompletionTime string `json:"completionTime,omitempty"`
	OutputImage    string `json:"outputImage,omitempty"`
}

// SealedOperation is the AIB sealed workflow operation to run
type SealedOperation string

// Sealed operation constants for each step in the AIB sealed workflow.
const (
	SealedPrepareReseal     SealedOperation = "prepare-reseal"
	SealedReseal            SealedOperation = "reseal"
	SealedExtractForSigning SealedOperation = "extract-for-signing"
	SealedInjectSigned      SealedOperation = "inject-signed"
)

// SealedOperationAPIPath returns the v1 API path prefix for the given sealed operation.
func SealedOperationAPIPath(op SealedOperation) string {
	switch op {
	case SealedPrepareReseal:
		return "/v1/prepare-reseals"
	case SealedReseal:
		return "/v1/reseals"
	case SealedExtractForSigning:
		return "/v1/extract-for-signings"
	case SealedInjectSigned:
		return "/v1/inject-signeds"
	default:
		return "/v1/reseals"
	}
}

// SealedRequest is the payload to create a sealed operation via the REST API
type SealedRequest struct {
	Name      string          `json:"name"`
	Operation SealedOperation `json:"operation,omitempty"`
	// Stages is an ordered list of operations (e.g. prepare-reseal, extract-for-signing, inject-signed, reseal). If set, Operation is ignored.
	Stages []string `json:"stages,omitempty"`
	// InputRef is the OCI reference to the input disk image (required)
	InputRef string `json:"inputRef"`
	// OutputRef is the OCI reference where to push the result (optional for extract-for-signing)
	OutputRef string `json:"outputRef,omitempty"`
	// SignedRef is the OCI reference to signed artifacts; required when operation is inject-signed
	SignedRef    string `json:"signedRef,omitempty"`
	AIBImage     string `json:"aibImage,omitempty"`
	BuilderImage string `json:"builderImage,omitempty"`
	// Architecture overrides the target architecture for the builder image (e.g., "amd64", "arm64").
	Architecture        string               `json:"architecture,omitempty"`
	StorageClass        string               `json:"storageClass,omitempty"`
	AIBExtraArgs        []string             `json:"aibExtraArgs,omitempty"`
	RegistryCredentials *RegistryCredentials `json:"registryCredentials,omitempty"`
	// KeySecretRef is the name of an existing secret containing the sealing key (data key "private-key").
	KeySecretRef string `json:"keySecretRef,omitempty"`
	// KeyPasswordSecretRef is the name of an existing secret containing the key password (data key "password").
	KeyPasswordSecretRef string `json:"keyPasswordSecretRef,omitempty"`
	// KeyContent is the PEM-encoded private key content (alternative to KeySecretRef; server creates a transient secret).
	KeyContent string `json:"keyContent,omitempty"`
	// KeyPassword is the password for an encrypted key (used with KeyContent).
	KeyPassword string `json:"keyPassword,omitempty"`
}

// SealedResponse is returned by POST and GET sealed operations
type SealedResponse struct {
	Name            string `json:"name"`
	Phase           string `json:"phase"`
	Message         string `json:"message"`
	RequestedBy     string `json:"requestedBy,omitempty"`
	StartTime       string `json:"startTime,omitempty"`
	CompletionTime  string `json:"completionTime,omitempty"`
	TaskRunName     string `json:"taskRunName,omitempty"`
	PipelineRunName string `json:"pipelineRunName,omitempty"`
	OutputRef       string `json:"outputRef,omitempty"`
}

// SealedListItem represents a sealed job in the list API
type SealedListItem struct {
	Name           string `json:"name"`
	Phase          string `json:"phase"`
	Message        string `json:"message"`
	RequestedBy    string `json:"requestedBy,omitempty"`
	CreatedAt      string `json:"createdAt"`
	CompletionTime string `json:"completionTime,omitempty"`
}
