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

package catalogimage

import (
	"context"
	"fmt"

	"github.com/containers/image/v5/types"
	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/s3meta"
)

const labelValueTrue = "true"

// PublishSource indicates where the catalog image was published from
type PublishSource string

const (
	// PublishSourceImageBuild indicates the image was published from an ImageBuild
	PublishSourceImageBuild PublishSource = "ImageBuild"
	// PublishSourceExternal indicates the image was added as an external reference
	PublishSourceExternal PublishSource = "External"
	// PublishSourceManual indicates the image was manually added via API
	PublishSourceManual PublishSource = "Manual"
	// PublishSourceScheduled indicates the image was published from a scheduled build
	PublishSourceScheduled PublishSource = "Scheduled"
)

// PublishOptions contains options for publishing an image to the catalog
type PublishOptions struct {
	// Name is the name for the CatalogImage resource
	Name string
	// Namespace is the namespace for the CatalogImage
	Namespace string
	// RegistryURL is the full URL to the image in the registry
	RegistryURL string
	// S3 locates an S3 image instead of RegistryURL
	S3 *automotivev1alpha1.CatalogS3Location
	// Digest is the optional content-addressable digest
	Digest string
	// BuilderImage retains the helper independently of the source build.
	BuilderImage string
	// Tags are category tags to apply
	Tags []string
	// Metadata contains automotive-specific metadata
	Metadata *automotivev1alpha1.CatalogImageMetadata
	// AuthSecretRef references credentials for private registries
	AuthSecretRef *automotivev1alpha1.AuthSecretReference
	// Source indicates where this image came from
	Source PublishSource
	// SourceImageBuildName is the name of the source ImageBuild (if applicable)
	SourceImageBuildName string
	// ScheduleName is the name of the ScheduledImageBuild that triggered this publish
	ScheduleName string
	// VerifyAccessibility determines if registry accessibility should be verified
	VerifyAccessibility bool
}

// Publisher handles publishing images to the catalog with audit event recording
type Publisher struct {
	client         client.Client
	registryClient RegistryClient
	s3Client       S3Client
	auditRecorder  *AuditRecorder
	log            logr.Logger
}

// NewPublisher creates a new Publisher
func NewPublisher(
	client client.Client,
	registryClient RegistryClient,
	auditRecorder *AuditRecorder,
	log logr.Logger,
) *Publisher {
	return &Publisher{
		client:         client,
		registryClient: registryClient,
		s3Client:       NewS3Client(),
		auditRecorder:  auditRecorder,
		log:            log.WithName("publisher"),
	}
}

// WithS3Client replaces the S3 client (for tests).
func (p *Publisher) WithS3Client(c S3Client) *Publisher {
	p.s3Client = c
	return p
}

// PublishResult contains the result of a publish operation
type PublishResult struct {
	// CatalogImage is the created CatalogImage resource
	CatalogImage *automotivev1alpha1.CatalogImage
	// Verified indicates if the image was verified accessible
	Verified bool
	// Metadata is the registry metadata extracted during verification
	Metadata *automotivev1alpha1.RegistryMetadata
}

// Publish creates or updates a CatalogImage and optionally verifies registry accessibility.
// Scheduled publishes also replace older entries at the same fixed registry tag.
func (p *Publisher) Publish(ctx context.Context, opts PublishOptions) (*PublishResult, error) {
	log := p.log.WithValues("name", opts.Name, "namespace", opts.Namespace, "location", opts.location())
	log.Info("Publishing image to catalog")

	// Verify accessibility if requested
	var registryMetadata *automotivev1alpha1.RegistryMetadata
	var artifactRefs []automotivev1alpha1.ArtifactReference
	var verified bool
	if opts.VerifyAccessibility {
		var err error
		verified, registryMetadata, artifactRefs, err = p.verifyAndExtractMetadata(ctx, opts)
		if err != nil {
			log.Error(err, "Failed to verify registry accessibility")
		}
	}
	if registryMetadata != nil && registryMetadata.ResolvedDigest != "" {
		opts.Digest = registryMetadata.ResolvedDigest
	}

	catalogImage, stale, err := p.resolveExisting(ctx, opts)
	if err != nil {
		return nil, err
	}

	if catalogImage != nil {
		p.updateCatalogImage(catalogImage, opts)

		if err := p.client.Update(ctx, catalogImage); err != nil {
			return nil, fmt.Errorf("failed to update CatalogImage: %w", err)
		}
		log.Info("Updated existing CatalogImage", "existingName", catalogImage.Name, "verified", verified)
	} else {
		catalogImage = p.buildCatalogImage(opts)

		if err := p.client.Create(ctx, catalogImage); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				return nil, fmt.Errorf("failed to create CatalogImage: %w", err)
			}
			existing := &automotivev1alpha1.CatalogImage{}
			if getErr := p.client.Get(ctx, client.ObjectKey{Name: opts.Name, Namespace: opts.Namespace}, existing); getErr != nil {
				return nil, fmt.Errorf("failed to get CatalogImage after create conflict: %w", getErr)
			}
			p.updateCatalogImage(existing, opts)
			if updErr := p.client.Update(ctx, existing); updErr != nil {
				return nil, fmt.Errorf("failed to update CatalogImage: %w", updErr)
			}
			catalogImage = existing
			log.Info("Updated existing CatalogImage after create conflict", "name", catalogImage.Name, "verified", verified)
		} else {
			log.Info("Successfully created CatalogImage", "verified", verified)
		}
	}

	if err := p.deleteStale(ctx, catalogImage.Name, stale); err != nil {
		return nil, err
	}

	if p.auditRecorder != nil {
		p.auditRecorder.RecordPublished(ctx, catalogImage, string(opts.Source))
	}

	applyStatus := func(ci *automotivev1alpha1.CatalogImage) {
		ci.Status.PublishedAt = GetCurrentTime()
		if opts.SourceImageBuildName != "" {
			ci.Status.SourceImageBuild = opts.SourceImageBuildName
		}
		if verified && registryMetadata != nil {
			ci.Status.RegistryMetadata = registryMetadata
			ci.Status.ArtifactRefs = artifactRefs
			ci.Status.LastVerificationTime = GetCurrentTime()
			ci.Status.Phase = automotivev1alpha1.CatalogImagePhaseAvailable
		}
	}
	// The controller reconciles a new entry right away (finalizer, phase), so
	// the first write can conflict; reapply the status to the latest copy.
	key := client.ObjectKeyFromObject(catalogImage)
	first := true
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !first {
			if getErr := p.client.Get(ctx, key, catalogImage); getErr != nil {
				return getErr
			}
		}
		first = false
		applyStatus(catalogImage)
		return p.client.Status().Update(ctx, catalogImage)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to update CatalogImage status: %w", err)
	}

	return &PublishResult{
		CatalogImage: catalogImage,
		Verified:     verified,
		Metadata:     registryMetadata,
	}, nil
}

// PublishFromImageBuild creates a CatalogImage from a completed ImageBuild.
func (p *Publisher) PublishFromImageBuild(
	ctx context.Context,
	imageBuild *automotivev1alpha1.ImageBuild,
	catalogName string,
	tags []string,
	authSecretRef *automotivev1alpha1.AuthSecretReference,
	source PublishSource,
) (*PublishResult, error) {
	log := p.log.WithValues("imageBuild", imageBuild.Name, "namespace", imageBuild.Namespace)

	// Validate ImageBuild is completed
	if imageBuild.Status.Phase != "Completed" {
		return nil, fmt.Errorf("ImageBuild is not completed: current phase is %s", imageBuild.Status.Phase)
	}

	registryURL, s3Location, s3Digest, err := ImageBuildLocation(imageBuild)
	if err != nil {
		return nil, err
	}

	// Determine catalog image name
	if catalogName == "" {
		catalogName = imageBuild.Name
	}

	// Build metadata from ImageBuild
	exportFormat := resolvedExportFormat(imageBuild)
	if imageBuild.Spec.GetContainerPush() != "" {
		exportFormat = "oci"
	}

	metadata := &automotivev1alpha1.CatalogImageMetadata{
		Architecture: NormalizeArchitecture(imageBuild.Spec.Architecture),
		Distro:       imageBuild.Spec.GetDistro(),
		BuildMode:    imageBuild.Spec.GetMode(),
		ExportFormat: exportFormat,
		Bootc:        imageBuild.Spec.GetMode() == "bootc",
	}

	// Add hardware target if specified
	if imageBuild.Spec.GetTarget() != "" {
		metadata.Targets = []automotivev1alpha1.HardwareTarget{
			{Name: imageBuild.Spec.GetTarget(), Verified: true},
		}
	}

	publishSource := source
	if publishSource == "" {
		publishSource = PublishSourceImageBuild
	}

	log.Info("Publishing ImageBuild to catalog", "catalogName", catalogName, "registryURL", registryURL,
		"s3", s3Location != nil, "source", publishSource)

	scheduleName := imageBuild.Labels[automotivev1alpha1.LabelScheduledImageBuildName]

	return p.Publish(ctx, PublishOptions{
		Name:                 catalogName,
		Namespace:            imageBuild.Namespace,
		RegistryURL:          registryURL,
		S3:                   s3Location,
		Digest:               s3Digest,
		Tags:                 tags,
		Metadata:             metadata,
		AuthSecretRef:        authSecretRef,
		Source:               publishSource,
		SourceImageBuildName: imageBuild.Name,
		BuilderImage:         imageBuild.Status.BuilderImageUsed,
		ScheduleName:         scheduleName,
		VerifyAccessibility:  true,
	})
}

// Only scheduled publishing owns the replacement of older entries sharing a URL.
func (p *Publisher) resolveExisting(
	ctx context.Context,
	opts PublishOptions,
) (current *automotivev1alpha1.CatalogImage, stale []automotivev1alpha1.CatalogImage, err error) {
	var named *automotivev1alpha1.CatalogImage
	if opts.Name != "" {
		got := &automotivev1alpha1.CatalogImage{}
		getErr := p.client.Get(ctx, client.ObjectKey{Name: opts.Name, Namespace: opts.Namespace}, got)
		if getErr == nil {
			named = got
		} else if client.IgnoreNotFound(getErr) != nil {
			return nil, nil, fmt.Errorf("failed to get catalog image %s: %w", opts.Name, getErr)
		}
	}

	if opts.Source != PublishSourceScheduled {
		return named, nil, nil
	}

	matches, err := p.listByLocation(ctx, opts.Namespace, opts.location())
	if err != nil {
		return nil, nil, err
	}

	keepName := opts.Name
	if named != nil {
		current = named
		keepName = named.Name
	}

	for i := range matches {
		if keepName != "" && matches[i].Name == keepName {
			if current == nil {
				current = matches[i].DeepCopy()
			}
			continue
		}
		stale = append(stale, matches[i])
	}
	return current, stale, nil
}

func (p *Publisher) listByLocation(ctx context.Context, namespace, location string) ([]automotivev1alpha1.CatalogImage, error) {
	if location == "" {
		return nil, nil
	}
	// The build API uses a direct client, without the controller's field indexes.
	var list automotivev1alpha1.CatalogImageList
	if err := p.client.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("failed to check for existing catalog image: %w", err)
	}
	var matches []automotivev1alpha1.CatalogImage
	for _, entry := range list.Items {
		if entry.Spec.Location() == location {
			matches = append(matches, entry)
		}
	}
	return matches, nil
}

func (p *Publisher) deleteStale(ctx context.Context, keepName string, stale []automotivev1alpha1.CatalogImage) error {
	for i := range stale {
		if keepName != "" && stale[i].Name == keepName {
			continue
		}
		if err := p.client.Delete(ctx, &stale[i]); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to delete stale CatalogImage %s: %w", stale[i].Name, err)
		}
		p.log.Info("Deleted stale CatalogImage after re-home", "staleName", stale[i].Name, "name", keepName)
	}
	return nil
}

// updateCatalogImage applies new PublishOptions to an existing CatalogImage.
func (p *Publisher) updateCatalogImage(catalogImage *automotivev1alpha1.CatalogImage, opts PublishOptions) {
	catalogImage.Spec.RegistryURL = opts.RegistryURL
	catalogImage.Spec.S3 = opts.S3
	catalogImage.Spec.Digest = opts.Digest
	catalogImage.Spec.BuilderImage = opts.BuilderImage
	catalogImage.Spec.Tags = opts.Tags
	catalogImage.Spec.AuthSecretRef = opts.AuthSecretRef
	catalogImage.Spec.Metadata = opts.Metadata

	if catalogImage.Labels == nil {
		catalogImage.Labels = make(map[string]string)
	}
	delete(catalogImage.Labels, automotivev1alpha1.LabelTarget)
	delete(catalogImage.Labels, automotivev1alpha1.LabelBootc)
	delete(catalogImage.Labels, automotivev1alpha1.LabelScheduledImageBuildName)
	if opts.Metadata != nil {
		if opts.Metadata.Architecture != "" {
			catalogImage.Labels[automotivev1alpha1.LabelArchitecture] = NormalizeArchitecture(opts.Metadata.Architecture)
		}
		if opts.Metadata.Distro != "" {
			catalogImage.Labels[automotivev1alpha1.LabelDistro] = opts.Metadata.Distro
		}
		if len(opts.Metadata.Targets) > 0 {
			catalogImage.Labels[automotivev1alpha1.LabelTarget] = opts.Metadata.Targets[0].Name
		}
		if opts.Metadata.Bootc {
			catalogImage.Labels[automotivev1alpha1.LabelBootc] = labelValueTrue
		}
	}
	catalogImage.Labels[automotivev1alpha1.LabelSourceType] = string(opts.Source)
	if opts.ScheduleName != "" {
		catalogImage.Labels[automotivev1alpha1.LabelScheduledImageBuildName] = opts.ScheduleName
	}
}

// buildCatalogImage creates a CatalogImage resource from PublishOptions
func (p *Publisher) buildCatalogImage(opts PublishOptions) *automotivev1alpha1.CatalogImage {
	catalogImage := &automotivev1alpha1.CatalogImage{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opts.Name,
			Namespace: opts.Namespace,
			Labels:    make(map[string]string),
		},
		Spec: automotivev1alpha1.CatalogImageSpec{
			RegistryURL:   opts.RegistryURL,
			S3:            opts.S3,
			Digest:        opts.Digest,
			BuilderImage:  opts.BuilderImage,
			Tags:          opts.Tags,
			AuthSecretRef: opts.AuthSecretRef,
			Metadata:      opts.Metadata,
		},
		Status: automotivev1alpha1.CatalogImageStatus{
			Phase:       automotivev1alpha1.CatalogImagePhasePending,
			PublishedAt: GetCurrentTime(),
		},
	}

	// Set source ImageBuild if applicable
	if opts.SourceImageBuildName != "" {
		catalogImage.Status.SourceImageBuild = opts.SourceImageBuildName
	}

	// Set labels for indexing
	if opts.Metadata != nil {
		if opts.Metadata.Architecture != "" {
			catalogImage.Labels[automotivev1alpha1.LabelArchitecture] = NormalizeArchitecture(opts.Metadata.Architecture)
		}
		if opts.Metadata.Distro != "" {
			catalogImage.Labels[automotivev1alpha1.LabelDistro] = opts.Metadata.Distro
		}
		if len(opts.Metadata.Targets) > 0 {
			catalogImage.Labels[automotivev1alpha1.LabelTarget] = opts.Metadata.Targets[0].Name
		}
		if opts.Metadata.Bootc {
			catalogImage.Labels[automotivev1alpha1.LabelBootc] = labelValueTrue
		}
	}

	// Set source type label
	catalogImage.Labels[automotivev1alpha1.LabelSourceType] = string(opts.Source)

	if opts.ScheduleName != "" {
		catalogImage.Labels[automotivev1alpha1.LabelScheduledImageBuildName] = opts.ScheduleName
	}

	return catalogImage
}

// verifyAndExtractMetadata verifies accessibility and extracts metadata
func (p *Publisher) verifyAndExtractMetadata(
	ctx context.Context,
	opts PublishOptions,
) (bool, *automotivev1alpha1.RegistryMetadata, []automotivev1alpha1.ArtifactReference, error) {
	if opts.S3 != nil {
		return p.verifyS3(ctx, opts)
	}

	// Get authentication config
	var auth *types.DockerAuthConfig
	var err error
	if opts.AuthSecretRef != nil {
		auth, err = GetAuthFromSecret(ctx, p.client, opts.AuthSecretRef, opts.Namespace)
		if err != nil {
			return false, nil, nil, fmt.Errorf("failed to get authentication: %w", err)
		}
	}

	// Verify accessibility
	accessible, err := p.registryClient.VerifyImageAccessible(ctx, opts.RegistryURL, auth)
	if err != nil {
		return false, nil, nil, fmt.Errorf("failed to verify registry accessibility: %w", err)
	}
	if !accessible {
		return false, nil, nil, fmt.Errorf("image not accessible at %s", opts.RegistryURL)
	}

	// Extract metadata
	metadata, err := p.registryClient.GetImageMetadata(ctx, opts.RegistryURL, auth)
	if err != nil {
		// Accessibility was confirmed, metadata extraction is optional
		p.log.Info("Image accessible but metadata extraction failed", "error", err)
		return true, nil, nil, nil
	}

	return true, metadata, nil, nil
}

// verifyS3 reads the metadata document. A digest recorded by the build must
// match, so a publish never pins content that replaced the build's output.
func (p *Publisher) verifyS3(
	ctx context.Context,
	opts PublishOptions,
) (bool, *automotivev1alpha1.RegistryMetadata, []automotivev1alpha1.ArtifactReference, error) {
	creds, err := GetS3CredentialsFromSecret(ctx, p.client, opts.S3.CredentialsSecret, opts.Namespace)
	if err != nil {
		return false, nil, nil, err
	}
	inspection, err := p.s3Client.Inspect(ctx, opts.S3, creds)
	if err != nil {
		return false, nil, nil, err
	}
	if opts.Digest != "" && inspection.Digest != opts.Digest {
		return false, nil, nil, fmt.Errorf("metadata document digest %s does not match the build's %s", inspection.Digest, opts.Digest)
	}
	return true, inspection.Metadata, inspection.Artifacts, nil
}

func (opts PublishOptions) location() string {
	if opts.S3 != nil {
		return opts.S3.URL()
	}
	return opts.RegistryURL
}

// ImageBuildLocation returns where a completed build published its image: a
// registry reference (container push first, then disk OCI export), or the S3
// metadata document with the digest the build recorded for it.
func ImageBuildLocation(imageBuild *automotivev1alpha1.ImageBuild) (
	registryURL string, s3 *automotivev1alpha1.CatalogS3Location, s3Digest string, err error,
) {
	if url := imageBuild.Spec.GetContainerPush(); url != "" {
		return url, nil, "", nil
	}
	if url := imageBuild.Spec.GetExportOCI(); url != "" {
		return url, nil, "", nil
	}
	if imageBuild.Spec.GetS3Bucket() == "" {
		return "", nil, "", fmt.Errorf("ImageBuild does not have a registry URL or S3 export configured")
	}
	export := imageBuild.Spec.Export.Disk.S3
	for _, artifact := range imageBuild.Status.Artifacts {
		if artifact.Kind != automotivev1alpha1.ArtifactKindS3Metadata {
			continue
		}
		bucket, key, parseErr := s3meta.ParseURL(artifact.URL)
		if parseErr != nil {
			return "", nil, "", parseErr
		}
		return "", &automotivev1alpha1.CatalogS3Location{
			Bucket:                bucket,
			MetadataKey:           key,
			Endpoint:              export.Endpoint,
			Region:                imageBuild.Spec.GetS3Region(),
			CredentialsSecret:     export.CredentialsSecret,
			InsecureSkipTLSVerify: export.InsecureSkipTLSVerify,
		}, artifact.Digest, nil
	}
	return "", nil, "", fmt.Errorf("ImageBuild exported to S3 without a metadata document; rebuild it with an operator that records S3 metadata")
}

// Unpublish removes a CatalogImage from the catalog with audit recording
func (p *Publisher) Unpublish(ctx context.Context, name, namespace string) error {
	log := p.log.WithValues("name", name, "namespace", namespace)
	log.Info("Removing image from catalog")

	catalogImage := &automotivev1alpha1.CatalogImage{}
	if err := p.client.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, catalogImage); err != nil {
		return fmt.Errorf("failed to get CatalogImage: %w", err)
	}

	// Record audit event before deletion
	if p.auditRecorder != nil {
		p.auditRecorder.RecordRemoved(ctx, catalogImage)
	}

	if err := p.client.Delete(ctx, catalogImage); err != nil {
		return fmt.Errorf("failed to delete CatalogImage: %w", err)
	}

	log.Info("Successfully removed CatalogImage from catalog")
	return nil
}

func resolvedExportFormat(imageBuild *automotivev1alpha1.ImageBuild) string {
	if imageBuild.Status.ResolvedExportFormat != "" {
		return imageBuild.Status.ResolvedExportFormat
	}
	return imageBuild.Spec.GetExportFormat()
}
