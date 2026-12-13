package buildapi

import (
	"strings"
	"testing"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
)

func TestResolveRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*buildcontract.BuildRequest)
		valid  bool
	}{
		{"valid", func(r *buildcontract.BuildRequest) {}, true},
		{"image assembly", func(r *buildcontract.BuildRequest) { r.Mode = buildcontract.ModeImage }, false},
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
