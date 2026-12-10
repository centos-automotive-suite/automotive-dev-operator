// Package s3meta defines the metadata document that push_artifact_s3.sh writes
// next to every S3 upload. It plays the role of an OCI manifest: build
// annotations use the same keys as the OCI manifest annotations, and each
// uploaded object is listed with its digest, size and per-layer annotations.
package s3meta

import (
	"encoding/json"
	"fmt"
	"strings"
)

// MediaType identifies a metadata document.
const MediaType = "application/vnd.automotive.s3.metadata.v1+json"

// SchemaVersion is the document version this package reads.
const SchemaVersion = 1

// Suffix is appended to the artifact key to name its metadata document.
const Suffix = ".metadata.json"

// MaxDocumentBytes bounds how much of a metadata document readers accept.
const MaxDocumentBytes = 1 << 20

// Document is the metadata written for one S3 push.
type Document struct {
	SchemaVersion int    `json:"schemaVersion"`
	MediaType     string `json:"mediaType"`
	// ArtifactType is the disk media type, as in an OCI artifact manifest.
	ArtifactType string `json:"artifactType"`
	// Created is the upload time (RFC 3339, UTC).
	Created string `json:"created"`
	// Annotations hold the build metadata under the OCI annotation keys.
	Annotations map[string]string `json:"annotations"`
	// Artifacts are the uploaded objects, in upload order.
	Artifacts []Artifact `json:"artifacts"`
	Storage   Storage    `json:"storage"`
}

// Artifact is one uploaded object, the counterpart of an OCI layer.
type Artifact struct {
	Key       string `json:"key"`
	Filename  string `json:"filename"`
	MediaType string `json:"mediaType"`
	// Digest is the sha256 of the object content ("sha256:<hex>").
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	// Annotations hold the OCI layer annotations (title, partition, decompressed size).
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Storage records where the objects were written.
type Storage struct {
	Bucket   string `json:"bucket"`
	Prefix   string `json:"prefix,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Region   string `json:"region,omitempty"`
}

// Parse decodes and validates a metadata document.
func Parse(data []byte) (*Document, error) {
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid S3 metadata document: %w", err)
	}
	if doc.MediaType != MediaType {
		return nil, fmt.Errorf("unexpected S3 metadata media type %q", doc.MediaType)
	}
	if doc.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported S3 metadata schema version %d", doc.SchemaVersion)
	}
	if len(doc.Artifacts) == 0 {
		return nil, fmt.Errorf("S3 metadata document lists no artifacts")
	}
	for _, a := range doc.Artifacts {
		if a.Key == "" || !strings.HasPrefix(a.Digest, "sha256:") {
			return nil, fmt.Errorf("S3 metadata artifact %q has no key or sha256 digest", a.Filename)
		}
	}
	return &doc, nil
}

// TotalSize is the summed size of all artifacts.
func (d *Document) TotalSize() int64 {
	var total int64
	for _, a := range d.Artifacts {
		total += a.Size
	}
	return total
}

// ParseURL splits an s3://bucket/key URL.
func ParseURL(url string) (bucket, key string, err error) {
	rest, ok := strings.CutPrefix(url, "s3://")
	if !ok {
		return "", "", fmt.Errorf("not an s3:// URL: %q", url)
	}
	bucket, key, _ = strings.Cut(rest, "/")
	if bucket == "" || key == "" {
		return "", "", fmt.Errorf("s3 URL %q needs a bucket and a key", url)
	}
	return bucket, key, nil
}
