package buildcmd

import (
	"strings"
	"testing"

	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/manifestschema"
)

func TestValidateSecurityFlagsInternalRegistry(t *testing.T) {
	tests := []struct {
		name         string
		secure       bool
		reproducible bool
		internal     bool
		wantError    string
	}{
		{name: "plain internal build", internal: true},
		{name: "secure external build", secure: true},
		{name: "reproducible external build", secure: true, reproducible: true},
		{name: "secure internal build", secure: true, internal: true, wantError: "--secure cannot be used with --internal-registry"},
		{name: "reproducible internal build", secure: true, reproducible: true, internal: true, wantError: "--secure cannot be used with --internal-registry"},
		{name: "reproducible without secure", reproducible: true, wantError: "--reproducible requires --secure"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := newTestDiskOpts()
			opts.Build.SecureBuild = tc.secure
			opts.Build.Reproducible = tc.reproducible
			opts.Registry.UseInternalRegistry = tc.internal

			err := NewHandler(opts).validateSecurityFlags()
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("validateSecurityFlags() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("validateSecurityFlags() error = %v, want substring %q", err, tc.wantError)
			}
		})
	}
}

func TestSecureBuildCommandsRejectInternalRegistry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		validate func(*Handler) error
	}{
		{name: "bootc", validate: (*Handler).validateBootcBuildFlags},
		{name: "build-dev", validate: func(h *Handler) error { return h.validateBuildDevOptions("example.aib.yml") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := newTestDiskOpts()
			opts.Build.SecureBuild = true
			opts.Registry.UseInternalRegistry = true
			err := tc.validate(NewHandler(opts))
			if err == nil || !strings.Contains(err.Error(), "--secure cannot be used with --internal-registry") {
				t.Fatalf("validation error = %v, want secure internal-registry rejection", err)
			}
		})
	}
}

func TestValidateBuilderCachePolicy(t *testing.T) {
	opts := newTestOpts()
	opts.Build.BuilderCachePolicy = "invalid"
	if err := NewHandler(opts).validateBootcBuildFlags(); err == nil || !strings.Contains(err.Error(), "--builder-cache-policy") {
		t.Fatalf("expected policy validation error, got %v", err)
	}
}

func TestLocalValidationImage(t *testing.T) {
	const (
		flagImage   = "quay.io/custom/aib:v1"
		configImage = "quay.io/cluster/aib:v2"
	)
	tests := []struct {
		name   string
		flag   string
		config *buildcontract.OperatorConfigResponse
		want   string
	}{
		{name: "explicit flag wins over operator config", flag: flagImage, config: &buildcontract.OperatorConfigResponse{AutomotiveImageBuilder: configImage}, want: flagImage},
		{name: "flag is trimmed", flag: " " + flagImage + " ", want: flagImage},
		{name: "operator config used when flag is unset", config: &buildcontract.OperatorConfigResponse{AutomotiveImageBuilder: configImage}, want: configImage},
		// With no flag and no config, the server's choice is unknown: skip the
		// local check rather than guess with an image that may differ from it.
		{name: "unset flag and unavailable config gives no image", want: ""},
		{name: "unset flag and config without an image gives no image", config: &buildcontract.OperatorConfigResponse{}, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := newTestDiskOpts()
			opts.Build.AutomotiveImageBuilder = tc.flag
			if got := NewHandler(opts).localValidationImage(tc.config); got != tc.want {
				t.Errorf("localValidationImage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateManifestSchemaSkipsWithoutImage(t *testing.T) {
	orig := validateFromImageFn
	defer func() { validateFromImageFn = orig }()
	validateFromImageFn = func(string, []byte) (manifestschema.ValidationResult, error) {
		t.Error("local validation ran without a known AIB image")
		return manifestschema.ValidationResult{Valid: true}, nil
	}
	if !NewHandler(newTestDiskOpts()).validateManifestSchema("", []byte("name: test")) {
		t.Error("validateManifestSchema() = false, want true when no image is known")
	}
}
