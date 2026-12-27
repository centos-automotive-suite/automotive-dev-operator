package buildapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/gin-gonic/gin"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestResolveRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*buildcontract.BuildRequest)
		valid  bool
	}{
		{"valid", func(r *buildcontract.BuildRequest) {}, true},
		{"bootc", func(r *buildcontract.BuildRequest) { r.Mode = buildcontract.ModeBootc }, true},
		{"disk", func(r *buildcontract.BuildRequest) { r.Mode = buildcontract.ModeDisk }, false},
		{"input lock", func(r *buildcontract.BuildRequest) { r.Lockfile = `{"version":1}` }, false},
		{"restore", func(r *buildcontract.BuildRequest) { r.RestoreSourcesRef = "registry/sources:latest" }, false},
		{"flash", func(r *buildcontract.BuildRequest) { r.FlashEnabled = true }, false},
		{"secure", func(r *buildcontract.BuildRequest) { r.SecureBuild = true }, false},
		{"workspace extra repo", func(r *buildcontract.BuildRequest) { r.ExtraRepos = []string{"my-ws:/workspace/export/rpms"} }, false},
		{"workspace local repo", func(r *buildcontract.BuildRequest) { r.LocalWorkspaceRepo = "my-ws:/workspace/export/rpms" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &buildcontract.BuildRequest{Name: "resolve-test", Manifest: "name: example\n", Mode: buildcontract.ModePackage, ResolveOnly: true}
			tc.change(req)
			if err := validateBuildRequest(req); (err == nil) != tc.valid {
				t.Fatalf("validation = %v", err)
			}
			if tc.valid && !buildAIBSpec(req, req.Manifest, "example.aib.yml", false).ResolveOnly {
				t.Fatal("resolution flag lost")
			}
		})
	}
}

// The API trims the exporter name and rejects one that cannot name an
// exporter at submission, rather than after the whole build. The full name
// table lives with normalizeFlashExporterName.
func TestBuildRequestRejectsAnInvalidExporterName(t *testing.T) {
	req := &buildcontract.BuildRequest{
		Name: "flash-build", Manifest: "name: example\n", Mode: buildcontract.ModePackage,
		FlashEnabled: true, FlashExporterName: "RPI_5",
	}
	if err := validateBuildRequest(req); err == nil || !strings.Contains(err.Error(), "invalid exporter name") {
		t.Fatalf("error = %v, want the invalid exporter name", err)
	}
}

// An existing lease is used as it is, so naming an exporter next to it would
// flash a device other than the one the user named.
func TestBuildRequestRejectsExporterNameWithLease(t *testing.T) {
	req := &buildcontract.BuildRequest{
		Name: "flash-build", Manifest: "name: example\n", Mode: buildcontract.ModePackage,
		FlashEnabled: true, FlashExporterName: "rpi-5", FlashLeaseName: "lease-1",
	}
	if err := validateBuildRequest(req); err == nil || !strings.Contains(err.Error(), "existing lease") {
		t.Fatalf("error = %v, want the exporter name and lease conflict", err)
	}
}

func TestLockedBuildRequest(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		mode                 buildcontract.Mode
		secure, repro, valid bool
	}{
		{"secure package without lock", buildcontract.ModePackage, true, false, true},
		{"reproducible package without lock", buildcontract.ModePackage, true, true, true},
		{"secure disk unsupported", buildcontract.ModeDisk, true, false, false},
		{"ordinary disk", buildcontract.ModeDisk, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &buildcontract.BuildRequest{Name: "locked-build", Mode: tc.mode, Manifest: "name: example\n", SecureBuild: tc.secure, Reproducible: tc.repro}
			if tc.mode == buildcontract.ModeDisk {
				req.ContainerRef = "registry.example/image:latest"
			}
			if err := validateBuildRequest(req); (err == nil) != tc.valid {
				t.Fatalf("validation=%v", err)
			}
		})
	}
}

func TestResolveRequestKeepsOCIRepository(t *testing.T) {
	ref := "quay.io/org/rpms:v1@sha256:" + strings.Repeat("a", 64)
	req := &buildcontract.BuildRequest{
		Name: "resolve-test", Manifest: "name: example\n", Mode: buildcontract.ModePackage, ResolveOnly: true,
		OCIRepoImages: []string{ref}, LocalRepo: true,
	}
	if err := validateBuildRequest(req); err != nil {
		t.Fatalf("resolution against an OCI repository rejected: %v", err)
	}
	if err := resolveOCIRepoImages(req); err != nil {
		t.Fatal(err)
	}
	repos := parseTestExtraRepos(t, req.CustomDefs)
	if len(repos) != 1 || repos[0].BaseURL != "file://"+tasks.OCIRepoMountPath || repos[0].Priority == nil || *repos[0].Priority != 1 {
		t.Fatalf("resolution repo definition differs from the build's: %+v", repos)
	}
	spec := buildAIBSpec(req, req.Manifest, "example.aib.yml", false)
	if !spec.ResolveOnly || len(spec.OCIRepoImages) != 1 || spec.OCIRepoImages[0] != ref {
		t.Fatalf("OCI repository not mounted for resolution: %+v", spec)
	}
}

// A resolution publishes its lockfile as an OCI artifact in either mode; a
// bootc container push would leave the lockfile unpublished.
func TestResolutionPublishesLockfileToInternalRegistry(t *testing.T) {
	for _, mode := range []buildcontract.Mode{buildcontract.ModePackage, buildcontract.ModeBootc} {
		t.Run(string(mode), func(t *testing.T) {
			k8s := newSealedTestClient(t, &api.OperatorConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
				Spec:       api.OperatorConfigSpec{OSBuilds: &api.OSBuildsConfig{ClusterRegistryRoute: "registry.example.com"}},
			})
			server := newTestServer(t, func(deps *apiDependencies) {
				deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return &rest.Config{}, nil }
				deps.loadOperatorConfig = func(context.Context, client.Client, string) (*api.OperatorConfig, error) {
					return nil, k8serrors.NewNotFound(api.GroupVersion.WithResource("operatorconfigs").GroupResource(), "config")
				}
				deps.createInternalRegistrySecret = func(context.Context, *rest.Config, string, string, int64) (string, error) {
					return "resolve-push-auth", nil
				}
			})
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/builds", nil)
			c.Set("requester", "alice")
			req := buildcontract.BuildRequest{Name: "demo-resolve", Mode: mode, ResolveOnly: true, UseInternalRegistry: true}
			if _, err := server.setupInternalRegistryBuild(t.Context(), c, k8s, "test-ns", &req); err != nil {
				t.Fatal(err)
			}
			want := generateRegistryImageRef(defaultInternalRegistryURL, "test-ns", "demo-resolve", "disk")
			if req.ExportOCI != want || req.ContainerPush != "" {
				t.Fatalf("exportOci=%q containerPush=%q, want only exportOci %q", req.ExportOCI, req.ContainerPush, want)
			}
		})
	}
}
