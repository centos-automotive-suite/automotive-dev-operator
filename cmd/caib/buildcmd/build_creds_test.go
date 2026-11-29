package buildcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func TestApplyRegistryCredentials_InternalRegistryWithEnvCreds(t *testing.T) {
	t.Setenv("REGISTRY_URL", "quay.io")
	t.Setenv("REGISTRY_USERNAME", "myuser")
	t.Setenv("REGISTRY_PASSWORD", "mypass")

	opts := newTestDiskOpts()
	opts.Registry.UseInternalRegistry = true
	h := NewHandler(opts)

	req := &buildcontract.BuildRequest{}
	if err := h.applyRegistryCredentialsToRequest(req); err != nil {
		t.Fatalf("applyRegistryCredentialsToRequest() error = %v", err)
	}

	if !req.UseInternalRegistry {
		t.Fatal("expected UseInternalRegistry = true")
	}
	if req.RegistryCredentials == nil {
		t.Fatal("expected RegistryCredentials to be set when env vars are provided")
	}
	if req.RegistryCredentials.AuthType != "username-password" {
		t.Fatalf("authType = %q, want username-password", req.RegistryCredentials.AuthType)
	}
	if req.RegistryCredentials.RegistryURL != "quay.io" {
		t.Fatalf("registryURL = %q, want quay.io", req.RegistryCredentials.RegistryURL)
	}
}

func TestApplyRegistryCredentials_InternalRegistryWithAuthFile(t *testing.T) {
	t.Setenv("REGISTRY_URL", "")
	t.Setenv("REGISTRY_USERNAME", "")
	t.Setenv("REGISTRY_PASSWORD", "")
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeTestAuthFile(t, authFile)

	opts := newTestDiskOpts()
	opts.Registry.UseInternalRegistry = true
	opts.Registry.AuthFile = authFile
	h := NewHandler(opts)

	req := &buildcontract.BuildRequest{}
	if err := h.applyRegistryCredentialsToRequest(req); err != nil {
		t.Fatalf("applyRegistryCredentialsToRequest() error = %v", err)
	}

	if !req.UseInternalRegistry {
		t.Fatal("expected UseInternalRegistry = true")
	}
	if req.RegistryCredentials == nil {
		t.Fatal("expected RegistryCredentials to be set when --registry-auth-file is provided")
	}
	if req.RegistryCredentials.AuthType != "docker-config" {
		t.Fatalf("authType = %q, want docker-config", req.RegistryCredentials.AuthType)
	}
}

func TestApplyRegistryCredentials_InternalRegistryNoCredsReturnsNil(t *testing.T) {
	t.Setenv("REGISTRY_URL", "")
	t.Setenv("REGISTRY_USERNAME", "")
	t.Setenv("REGISTRY_PASSWORD", "")

	opts := newTestDiskOpts()
	opts.Registry.UseInternalRegistry = true
	h := NewHandler(opts)

	req := &buildcontract.BuildRequest{}
	if err := h.applyRegistryCredentialsToRequest(req); err != nil {
		t.Fatalf("applyRegistryCredentialsToRequest() error = %v", err)
	}

	if !req.UseInternalRegistry {
		t.Fatal("expected UseInternalRegistry = true")
	}
	if req.RegistryCredentials != nil {
		t.Fatalf("expected nil RegistryCredentials when no creds provided, got %+v", req.RegistryCredentials)
	}
}

func writeTestAuthFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("failed to create directory: %v", err)
	}
	content := []byte(`{"auths":{"quay.io":{"auth":"dGVzdDp0ZXN0"}}}`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("failed to write auth file: %v", err)
	}
}

func TestApplyRegistryCredentials_PushWithoutCredentials(t *testing.T) {
	tests := []struct {
		name     string
		internal bool
		push     string
		pushDisk string
		envCreds bool
		wantErr  string // "" when the request goes ahead without credentials
	}{
		{name: "container push", push: "push.test.local/org/os:v1", wantErr: "no registry credentials found for push.test.local to push push.test.local/org/os:v1"},
		{name: "disk push", pushDisk: "push.test.local/org/disk:v1", wantErr: "no registry credentials found for push.test.local to push push.test.local/org/disk:v1"},
		{name: "push without a registry", push: "org/os:v1", envCreds: true, wantErr: "cannot tell which registry org/os:v1 is on"},
		{name: "hybrid push", internal: true, push: "push.test.local/org/os:v1"},
		{name: "no push"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("REGISTRY_URL", "")
			t.Setenv("REGISTRY_USERNAME", "")
			t.Setenv("REGISTRY_PASSWORD", "")
			if tt.envCreds {
				t.Setenv("REGISTRY_USERNAME", "myuser")
				t.Setenv("REGISTRY_PASSWORD", "mypass")
			}
			t.Setenv("REGISTRY_AUTH_FILE", "")
			t.Setenv("XDG_RUNTIME_DIR", "")
			t.Setenv("DOCKER_CONFIG", "")
			t.Setenv("HOME", t.TempDir())

			opts := newTestDiskOpts()
			opts.Registry.UseInternalRegistry = tt.internal
			opts.Registry.ContainerPush = tt.push
			opts.Registry.ExportOCI = tt.pushDisk
			req := &buildcontract.BuildRequest{}
			err := NewHandler(opts).applyRegistryCredentialsToRequest(req)

			if tt.wantErr == "" {
				if err != nil || req.RegistryCredentials != nil {
					t.Fatalf("error = %v, credentials = %+v; want the request to go ahead without credentials", err, req.RegistryCredentials)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
