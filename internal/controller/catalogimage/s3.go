package catalogimage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/s3meta"
)

var (
	// ErrS3NotFound means the metadata document or an artifact it lists is missing.
	ErrS3NotFound = errors.New("S3 object not found")
	// ErrS3InvalidMetadata means the metadata document cannot be used.
	ErrS3InvalidMetadata = errors.New("invalid S3 metadata document")
)

// S3Credentials are static S3 access keys.
type S3Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
}

// S3Inspection is what the catalog learns from an S3 image.
type S3Inspection struct {
	// Digest is the sha256 of the metadata document.
	Digest    string
	Metadata  *automotivev1alpha1.RegistryMetadata
	Artifacts []automotivev1alpha1.ArtifactReference
}

// S3Client reads S3 catalog images.
type S3Client interface {
	// Inspect reads the metadata document and confirms every artifact it
	// lists exists with the recorded size.
	Inspect(ctx context.Context, loc *automotivev1alpha1.CatalogS3Location, creds *S3Credentials) (*S3Inspection, error)
}

// MinioS3Client implements S3Client for AWS S3 and S3-compatible stores.
type MinioS3Client struct{}

// NewS3Client returns the default S3 client.
func NewS3Client() *MinioS3Client { return &MinioS3Client{} }

// Inspect implements S3Client.
func (c *MinioS3Client) Inspect(
	ctx context.Context,
	loc *automotivev1alpha1.CatalogS3Location,
	creds *S3Credentials,
) (*S3Inspection, error) {
	mc, err := newMinioClient(loc, creds)
	if err != nil {
		return nil, err
	}
	obj, err := mc.GetObject(ctx, loc.Bucket, loc.MetadataKey, minio.GetObjectOptions{})
	if err != nil {
		return nil, s3Error(err, loc.URL())
	}
	defer func() { _ = obj.Close() }()
	data, err := io.ReadAll(io.LimitReader(obj, s3meta.MaxDocumentBytes+1))
	if err != nil {
		return nil, s3Error(err, loc.URL())
	}
	inspection, doc, err := inspectDocument(loc, data)
	if err != nil {
		return nil, err
	}
	for _, a := range doc.Artifacts {
		info, err := mc.StatObject(ctx, loc.Bucket, a.Key, minio.StatObjectOptions{})
		if err != nil {
			return nil, s3Error(err, "s3://"+loc.Bucket+"/"+a.Key)
		}
		if info.Size != a.Size {
			return nil, fmt.Errorf("%w: s3://%s/%s is %d bytes, metadata records %d",
				ErrS3InvalidMetadata, loc.Bucket, a.Key, info.Size, a.Size)
		}
	}
	return inspection, nil
}

// inspectDocument turns a metadata document into catalog status, mirroring
// what the registry client reads from an OCI manifest.
func inspectDocument(loc *automotivev1alpha1.CatalogS3Location, data []byte) (*S3Inspection, *s3meta.Document, error) {
	if len(data) > s3meta.MaxDocumentBytes {
		return nil, nil, fmt.Errorf("%w: larger than %d bytes", ErrS3InvalidMetadata, s3meta.MaxDocumentBytes)
	}
	doc, err := s3meta.Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrS3InvalidMetadata, err)
	}
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	spec := oci.Get()
	metadata := &automotivev1alpha1.RegistryMetadata{
		ResolvedDigest:       digest,
		MediaType:            s3meta.MediaType,
		SizeBytes:            doc.TotalSize(),
		LayerCount:           len(doc.Artifacts),
		BuilderImageResolved: true,
		Annotations:          doc.Annotations,
	}
	if arch := doc.Annotations[spec.AnnotationKey("arch")]; arch != "" {
		metadata.Platform = &automotivev1alpha1.PlatformInfo{Architecture: NormalizeArchitecture(arch), OS: "linux"}
	}
	if builder := doc.Annotations[spec.AnnotationKey("builder-image")]; builder != "" {
		metadata.BuilderImages = []string{builder}
	}
	if created, err := time.Parse(time.RFC3339, doc.Created); err == nil {
		metadata.CreatedAt = &metav1.Time{Time: created}
	}

	artifacts := make([]automotivev1alpha1.ArtifactReference, 0, len(doc.Artifacts))
	for _, a := range doc.Artifacts {
		artifacts = append(artifacts, automotivev1alpha1.ArtifactReference{
			Type:      artifactKind(a.MediaType),
			URL:       "s3://" + loc.Bucket + "/" + a.Key,
			Digest:    a.Digest,
			SizeBytes: a.Size,
			Format:    a.MediaType,
		})
	}
	return &S3Inspection{Digest: digest, Metadata: metadata, Artifacts: artifacts}, doc, nil
}

// artifactKind shortens a media type to the disk format, such as
// application/vnd.automotive.disk.simg+xz -> simg.
func artifactKind(mediaType string) string {
	for format, mt := range oci.Get().MediaTypes.DiskFormats {
		if mediaType == mt || strings.HasPrefix(mediaType, mt+"+") {
			return format
		}
	}
	return "file"
}

func newMinioClient(loc *automotivev1alpha1.CatalogS3Location, creds *S3Credentials) (*minio.Client, error) {
	endpoint, secure := "s3.amazonaws.com", true
	if loc.Endpoint != "" {
		u, err := url.Parse(loc.Endpoint)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid S3 endpoint %q", loc.Endpoint)
		}
		endpoint, secure = u.Host, u.Scheme != "http"
	}

	var c *credentials.Credentials
	if creds != nil {
		c = credentials.NewStaticV4(creds.AccessKeyID, creds.SecretAccessKey, "")
	} else {
		c = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{}, &credentials.FileAWSCredentials{}, &credentials.IAM{},
		})
	}

	transport, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, err
	}
	if secure && loc.InsecureSkipTLSVerify && transport.TLSClientConfig != nil {
		// Opted into per catalog entry, matching the build's S3 export setting.
		transport.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // user-requested for self-signed endpoints
	}
	return minio.New(endpoint, &minio.Options{
		Creds:     c,
		Secure:    secure,
		Region:    loc.Region,
		Transport: transport,
	})
}

func s3Error(err error, url string) error {
	resp := minio.ToErrorResponse(err)
	switch {
	case resp.StatusCode == http.StatusNotFound, resp.Code == "NoSuchKey", resp.Code == "NoSuchBucket", resp.Code == "NotFound":
		return fmt.Errorf("%w: %s", ErrS3NotFound, url)
	default:
		return fmt.Errorf("failed to read %s: %w", url, err)
	}
}

// GetS3CredentialsFromSecret reads access keys from a secret with keys
// access-key-id and secret-access-key. An empty name returns nil, meaning the
// operator's ambient credentials.
func GetS3CredentialsFromSecret(ctx context.Context, c client.Client, name, namespace string) (*S3Credentials, error) {
	if name == "" {
		return nil, nil
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, secret); err != nil {
		return nil, fmt.Errorf("failed to get S3 credentials secret %s: %w", name, err)
	}
	creds := &S3Credentials{
		AccessKeyID:     strings.TrimSpace(string(secret.Data["access-key-id"])),
		SecretAccessKey: strings.TrimSpace(string(secret.Data["secret-access-key"])),
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("S3 credentials secret %s needs access-key-id and secret-access-key", name)
	}
	return creds, nil
}
