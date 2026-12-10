package v1alpha1

import (
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestCatalogImageLocationAdmission checks against a real API server that a
// CatalogImage names exactly one location: a registry URL or an S3 document.
func TestCatalogImageLocationAdmission(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS or run make test for CRD admission tests")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{getCRDPath()}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	k8s, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	s3 := &CatalogS3Location{Bucket: "builds", MetadataKey: "ws/b1/disk.raw.xz.metadata.json"}
	const oneLocation = "exactly one of registryUrl or s3 must be set"
	for _, tc := range []struct {
		name    string
		spec    CatalogImageSpec
		wantErr string
	}{
		{name: "registry", spec: CatalogImageSpec{RegistryURL: "quay.io/example/demo:disk"}},
		{name: "s3", spec: CatalogImageSpec{S3: s3}},
		{name: "both", spec: CatalogImageSpec{RegistryURL: "quay.io/example/demo:disk", S3: s3}, wantErr: oneLocation},
		{name: "neither", spec: CatalogImageSpec{}, wantErr: oneLocation},
		{name: "s3 without key", spec: CatalogImageSpec{S3: &CatalogS3Location{Bucket: "builds"}}, wantErr: "metadataKey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := k8s.Create(t.Context(), &CatalogImage{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "demo-", Namespace: "default"},
				Spec:       tc.spec,
			})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid spec rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("admission error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
