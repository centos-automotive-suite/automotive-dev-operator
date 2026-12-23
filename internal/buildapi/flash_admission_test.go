package buildapi

import (
	"context"
	"os"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// The API server rejects an ImageBuild that names an exporter and also uses an
// existing lease, so a CR created without the Build API cannot combine them.
func TestFlashExporterNameWithLeaseAdmission(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS or run make test for CRD admission tests")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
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
	if err := automotivev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	k8s, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, leaseName, exporterName string
		valid                         bool
	}{
		{name: "name-only", exporterName: "rpi-5", valid: true},
		{name: "lease-only", leaseName: "lease-1", valid: true},
		{name: "name-with-lease", leaseName: "lease-1", exporterName: "rpi-5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := &automotivev1alpha1.ImageBuild{
				ObjectMeta: metav1.ObjectMeta{Name: "flash-" + tc.name, Namespace: "default"},
				Spec: automotivev1alpha1.ImageBuildSpec{
					Architecture: "arm64",
					AIB:          &automotivev1alpha1.AIBSpec{Distro: "autosd", Target: "qemu", Mode: "package", Manifest: "name: example\n"},
					Flash: &automotivev1alpha1.FlashSpec{
						ClientConfigSecretRef: "client", LeaseName: tc.leaseName, ExporterName: tc.exporterName,
					},
				},
			}
			err := k8s.Create(context.Background(), build)
			if tc.valid && err != nil {
				t.Fatalf("valid flash target rejected: %v", err)
			}
			if !tc.valid && !k8serrors.IsInvalid(err) {
				t.Fatalf("exporter name with lease admitted: %v", err)
			}
		})
	}
}
