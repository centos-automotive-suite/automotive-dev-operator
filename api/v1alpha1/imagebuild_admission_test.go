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

// TestImageBuildRegistrySecretAdmission checks against a real API server that
// an export is only admitted with the Secrets its push and flash read, for
// ImageBuilds and for the ImageBuildSpec a ScheduledImageBuild templates.
func TestImageBuildRegistrySecretAdmission(t *testing.T) {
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

	meta := metav1.ObjectMeta{GenerateName: "demo-", Namespace: "default"}
	kinds := []struct {
		name string
		wrap func(ImageBuildSpec) client.Object
	}{
		{"ImageBuild", func(spec ImageBuildSpec) client.Object {
			return &ImageBuild{ObjectMeta: meta, Spec: spec}
		}},
		{"ScheduledImageBuild", func(spec ImageBuildSpec) client.Object {
			return &ScheduledImageBuild{ObjectMeta: meta, Spec: ScheduledImageBuildSpec{
				Schedule:           "0 2 * * *",
				ImageBuildTemplate: ImageBuildTemplateSpec{Spec: spec},
			}}
		}},
	}

	const internalDisk = "image-registry.openshift-image-registry.svc:5000/default/demo:disk"
	const missingPushSecret = "pushSecretRef is required when export.disk.oci is set"
	const missingDiskBuildSecret = "secretRef is required when export.disk.oci is set"
	const missingContainerSecret = "secretRef is required when export.container is set"
	const exporterNameWithLease = "exporterName cannot be used with an existing lease"
	for _, tc := range []struct {
		name    string
		spec    ImageBuildSpec
		wantErr string
	}{
		{
			name: "hybrid push with both Secrets",
			spec: ImageBuildSpec{
				SecretRef:     "demo-external-registry-auth",
				PushSecretRef: "demo-internal-registry-auth",
				Export: &ExportSpec{
					UseServiceAccountAuth: true,
					Container:             "ghcr.io/example/demo:latest",
					Disk:                  &DiskExport{OCI: internalDisk},
				},
			},
		},
		{
			name: "external push with both Secrets",
			spec: ImageBuildSpec{
				SecretRef:     "demo-external-registry-auth",
				PushSecretRef: "demo-push-auth",
				Export: &ExportSpec{
					Container: "quay.io/example/demo:latest",
					Disk:      &DiskExport{OCI: "quay.io/example/demo:disk"},
				},
			},
		},
		{
			name: "disk push with only the build Secret",
			spec: ImageBuildSpec{
				SecretRef: "demo-registry-auth",
				Export:    &ExportSpec{Disk: &DiskExport{OCI: "quay.io/example/demo:disk"}},
			},
			wantErr: missingPushSecret,
		},
		{
			// Flash pulls an external disk with the build Secret.
			name: "external disk push with only the push Secret",
			spec: ImageBuildSpec{
				PushSecretRef: "demo-push-auth",
				Export:        &ExportSpec{Disk: &DiskExport{OCI: "quay.io/example/demo:disk"}},
			},
			wantErr: missingDiskBuildSecret,
		},
		{
			name: "internal disk push without a Secret",
			spec: ImageBuildSpec{
				Export: &ExportSpec{UseServiceAccountAuth: true, Disk: &DiskExport{OCI: internalDisk}},
			},
			wantErr: missingPushSecret,
		},
		{
			name: "container push without a Secret",
			spec: ImageBuildSpec{
				Export: &ExportSpec{Container: "quay.io/example/demo:latest"},
			},
			wantErr: missingContainerSecret,
		},
		{
			name: "flash to a named exporter",
			spec: ImageBuildSpec{Flash: &FlashSpec{ClientConfigSecretRef: "client", ExporterName: "rpi-5"}},
		},
		{
			name: "flash on an existing lease",
			spec: ImageBuildSpec{Flash: &FlashSpec{ClientConfigSecretRef: "client", LeaseName: "lease-1"}},
		},
		{
			// The lease is used as it is, so the name would be ignored.
			name:    "flash to a named exporter on an existing lease",
			spec:    ImageBuildSpec{Flash: &FlashSpec{ClientConfigSecretRef: "client", ExporterName: "rpi-5", LeaseName: "lease-1"}},
			wantErr: exporterNameWithLease,
		},
	} {
		for _, kind := range kinds {
			t.Run(tc.name+"/"+kind.name, func(t *testing.T) {
				err := k8s.Create(t.Context(), kind.wrap(tc.spec))
				if tc.wantErr == "" {
					if err != nil {
						t.Fatalf("valid spec rejected: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "no such key") {
					t.Fatalf("admission error = %v, want %q", err, tc.wantErr)
				}
			})
		}
	}
}
