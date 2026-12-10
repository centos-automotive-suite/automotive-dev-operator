package catalog

import (
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

func TestToCatalogImageResponseS3(t *testing.T) {
	img := &automotivev1alpha1.CatalogImage{
		Spec: automotivev1alpha1.CatalogImageSpec{S3: &automotivev1alpha1.CatalogS3Location{
			Bucket: "builds", MetadataKey: "ws/disk.raw.xz.metadata.json",
		}},
		Status: automotivev1alpha1.CatalogImageStatus{
			RegistryMetadata: &automotivev1alpha1.RegistryMetadata{
				Annotations: map[string]string{"automotive.sdv.cloud.redhat.com/aib-version": "1.3.8"},
			},
		},
	}
	got := ToCatalogImageResponse(img)
	if got.RegistryURL != "" || got.S3URL != "s3://builds/ws/disk.raw.xz.metadata.json" {
		t.Errorf("registryUrl=%q s3Url=%q", got.RegistryURL, got.S3URL)
	}
	if got.DownloadURL != got.S3URL {
		t.Errorf("downloadUrl = %q without artifact refs", got.DownloadURL)
	}
	if got.Annotations["automotive.sdv.cloud.redhat.com/aib-version"] != "1.3.8" {
		t.Errorf("annotations = %v", got.Annotations)
	}

	img.Status.ArtifactRefs = []automotivev1alpha1.ArtifactReference{{Type: "raw", URL: "s3://builds/ws/disk.raw.xz"}}
	if got := ToCatalogImageResponse(img); got.DownloadURL != "s3://builds/ws/disk.raw.xz" {
		t.Errorf("downloadUrl = %q, want the disk object", got.DownloadURL)
	}
}
