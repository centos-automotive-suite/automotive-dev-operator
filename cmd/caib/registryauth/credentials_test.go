package registryauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	authTypeDockerConfig = "docker-config"
	testRegistryQuayIO   = "quay.io"
)

func TestExtractRegistryCredentials_FromPrimaryRefAndEnv(t *testing.T) {
	t.Setenv("REGISTRY_USERNAME", "user1")
	t.Setenv("REGISTRY_PASSWORD", "pass1")

	gotURL, gotUser, gotPass := ExtractRegistryCredentials(testRegistryQuayIO+"/org/image:latest", "")
	if gotURL != testRegistryQuayIO {
		t.Fatalf("registry URL = %q, want %q", gotURL, testRegistryQuayIO)
	}
	if gotUser != "user1" || gotPass != "pass1" {
		t.Fatalf("unexpected credentials: user=%q pass=%q", gotUser, gotPass)
	}
}

func TestExtractRegistryCredentials_FromSecondaryRef(t *testing.T) {
	t.Setenv("REGISTRY_USERNAME", "")
	t.Setenv("REGISTRY_PASSWORD", "")

	gotURL, _, _ := ExtractRegistryCredentials("", "ghcr.io/org/image:v1")
	if gotURL != "ghcr.io" {
		t.Fatalf("registry URL = %q, want %q", gotURL, "ghcr.io")
	}
}

func TestExtractRegistryCredentials_UnqualifiedRefDoesNotInferRegistry(t *testing.T) {
	t.Setenv("REGISTRY_USERNAME", "")
	t.Setenv("REGISTRY_PASSWORD", "")

	gotURL, _, _ := ExtractRegistryCredentials("image:latest", "")
	if gotURL != "" {
		t.Fatalf("registry URL = %q, want empty", gotURL)
	}
}

func TestValidateRegistryCredentials_PartialCredentialsError(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		user    string
		pass    string
		wantErr bool
	}{
		{name: "both set", url: testRegistryQuayIO, user: "u", pass: "p", wantErr: false},
		{name: "neither set", url: testRegistryQuayIO, user: "", pass: "", wantErr: false},
		{name: "no registry URL", url: "", user: "u", pass: "", wantErr: false},
		{name: "username only", url: testRegistryQuayIO, user: "u", pass: "", wantErr: true},
		{name: "password only", url: testRegistryQuayIO, user: "", pass: "p", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRegistryCredentials(tt.url, tt.user, tt.pass)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateRegistryCredentials() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestResolveRegistryCredentials_ExplicitAuthFileOverridesEnv(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		testRegistryQuayIO: {"auth": "from-file-token"},
	})

	creds, err := ResolveRegistryCredentials(testRegistryQuayIO, "env-user", "env-pass", authFile)
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds == nil {
		t.Fatal("expected non-nil credentials")
	}
	if creds.AuthType != authTypeDockerConfig {
		t.Fatalf("authType = %q, want %s", creds.AuthType, authTypeDockerConfig)
	}
	if !strings.Contains(creds.DockerConfig, "from-file-token") {
		t.Fatalf("expected docker-config payload from explicit file")
	}
}

func TestResolveRegistryCredentials_ExplicitAuthFileWithEmptyRegistryURL(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		testRegistryQuayIO: {"auth": "from-file-token"},
	})

	creds, err := ResolveRegistryCredentials("", "", "", authFile)
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds == nil {
		t.Fatal("expected non-nil credentials")
	}
	if creds.AuthType != authTypeDockerConfig {
		t.Fatalf("authType = %q, want %s", creds.AuthType, authTypeDockerConfig)
	}
	if creds.RegistryURL != "" {
		t.Fatalf("registryURL = %q, want empty", creds.RegistryURL)
	}
	if !strings.Contains(creds.DockerConfig, "from-file-token") {
		t.Fatalf("expected docker-config payload from explicit file")
	}
}

func TestResolveRegistryCredentials_UsesEnvCredentialsWhenNoAuthFile(t *testing.T) {
	creds, err := ResolveRegistryCredentials(testRegistryQuayIO, "env-user", "env-pass", "")
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds == nil {
		t.Fatal("expected non-nil credentials")
	}
	if creds.AuthType != "username-password" {
		t.Fatalf("authType = %q, want username-password", creds.AuthType)
	}
	if creds.Username != "env-user" || creds.Password != "env-pass" {
		t.Fatalf("unexpected username/password: user=%q pass=%q", creds.Username, creds.Password)
	}
}

func TestResolveRegistryCredentials_AutoDiscoversAuthJSONFallback(t *testing.T) {
	baseDir := t.TempDir()
	homeDir := filepath.Join(baseDir, "home")
	homeAuth := filepath.Join(homeDir, ".config", "containers", "auth.json")
	writeAuthFile(t, homeAuth, map[string]map[string]string{
		"fallback.test.local": {"auth": "from-home-authjson"},
	})

	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "runtime"))
	t.Setenv("HOME", homeDir)

	creds, err := ResolveRegistryCredentials("fallback.test.local", "", "", "")
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds == nil {
		t.Fatal("expected non-nil credentials from auth.json fallback")
	}
	if creds.AuthType != authTypeDockerConfig {
		t.Fatalf("authType = %q, want %s", creds.AuthType, authTypeDockerConfig)
	}
	if !strings.Contains(creds.DockerConfig, "from-home-authjson") {
		t.Fatalf("expected docker-config payload from discovered auth.json")
	}
}

func TestExtractRegistryCredentials_FallsBackToRegistryURLEnv(t *testing.T) {
	t.Setenv("REGISTRY_URL", testRegistryQuayIO)
	t.Setenv("REGISTRY_USERNAME", "user1")
	t.Setenv("REGISTRY_PASSWORD", "pass1")

	gotURL, gotUser, gotPass := ExtractRegistryCredentials("", "")
	if gotURL != testRegistryQuayIO {
		t.Fatalf("registry URL = %q, want %q", gotURL, testRegistryQuayIO)
	}
	if gotUser != "user1" || gotPass != "pass1" {
		t.Fatalf("unexpected credentials: user=%q pass=%q", gotUser, gotPass)
	}
}

func TestExtractRegistryCredentials_RefTakesPrecedenceOverRegistryURLEnv(t *testing.T) {
	t.Setenv("REGISTRY_URL", "should-not-use.io")
	t.Setenv("REGISTRY_USERNAME", "user1")
	t.Setenv("REGISTRY_PASSWORD", "pass1")

	gotURL, _, _ := ExtractRegistryCredentials(testRegistryQuayIO+"/org/image:latest", "")
	if gotURL != testRegistryQuayIO {
		t.Fatalf("registry URL = %q, want %q (ref should take precedence)", gotURL, testRegistryQuayIO)
	}
}

func TestExtractRegistryCredentials_EmptyRefsAndNoEnvReturnsEmpty(t *testing.T) {
	t.Setenv("REGISTRY_URL", "")
	t.Setenv("REGISTRY_USERNAME", "")
	t.Setenv("REGISTRY_PASSWORD", "")

	gotURL, gotUser, gotPass := ExtractRegistryCredentials("", "")
	if gotURL != "" {
		t.Fatalf("registry URL = %q, want empty", gotURL)
	}
	if gotUser != "" || gotPass != "" {
		t.Fatalf("expected empty credentials, got user=%q pass=%q", gotUser, gotPass)
	}
}

func TestResolveRegistryCredentials_RegistryURLEnvWithUsernamePassword(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	creds, err := ResolveRegistryCredentials(testRegistryQuayIO, "myuser", "mypass", "")
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds == nil {
		t.Fatal("expected non-nil credentials")
	}
	if creds.AuthType != "username-password" {
		t.Fatalf("authType = %q, want username-password", creds.AuthType)
	}
	if creds.RegistryURL != testRegistryQuayIO {
		t.Fatalf("registryURL = %q, want %s", creds.RegistryURL, testRegistryQuayIO)
	}
	if creds.Username != "myuser" || creds.Password != "mypass" {
		t.Fatalf("unexpected creds: user=%q pass=%q", creds.Username, creds.Password)
	}
}

func TestResolveRegistryCredentials_WarnsWhenCredsSetButNoURL(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	creds, err := ResolveRegistryCredentials("", "myuser", "mypass", "")
	if err != nil {
		t.Fatalf("ResolveRegistryCredentials() error = %v", err)
	}
	if creds != nil {
		t.Fatalf("expected nil credentials when no registry URL, got %+v", creds)
	}
}

func TestResolveRegistryCredentials_PartialCredentialsValidation(t *testing.T) {
	_, err := ResolveRegistryCredentials(testRegistryQuayIO, "user-only", "", "")
	if err == nil {
		t.Fatal("expected validation error for partial credentials")
	}
	if !strings.Contains(err.Error(), "REGISTRY_PASSWORD is set but REGISTRY_USERNAME is missing") &&
		!strings.Contains(err.Error(), "REGISTRY_USERNAME is set but REGISTRY_PASSWORD is missing") {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestResolveRegistryCredentials_SendsOnlyAuthEntries(t *testing.T) {
	// A test host, so discovery cannot pick up real credentials from
	// /run/containers/<uid>/auth.json, which comes before ~/.docker and which a
	// test cannot move.
	const registry = "push.test.local"
	// A Docker config as Docker Desktop and gcloud leave it: inline entries next
	// to credential helpers, which skopeo and oras in the build pod would try to run.
	const dockerConfig = `{
		"auths": {
			"push.test.local": {"auth": "cHVzaDpwYXNz"},
			"registry.redhat.io": {"username": "rh", "password": "rh-pass", "registrytoken": "rh-token"}
		},
		"credsStore": "desktop",
		"credHelpers": {"gcr.io": "gcloud"},
		"currentContext": "default"
	}`
	want := map[string]any{"auths": map[string]any{
		"push.test.local":    map[string]any{"auth": "cHVzaDpwYXNz"},
		"registry.redhat.io": map[string]any{"username": "rh", "password": "rh-pass", "registrytoken": "rh-token"},
	}}

	tests := []struct {
		name     string
		registry string
		explicit bool
	}{
		{name: "explicit file", registry: registry, explicit: true},
		{name: "explicit file without a registry", registry: "", explicit: true},
		{name: "discovered file", registry: registry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			homeDir := t.TempDir()
			path := filepath.Join(homeDir, ".docker", "config.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(dockerConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("REGISTRY_AUTH_FILE", "")
			t.Setenv("XDG_RUNTIME_DIR", "")
			t.Setenv("DOCKER_CONFIG", "")
			t.Setenv("HOME", homeDir)
			explicitAuthFile := ""
			if tt.explicit {
				explicitAuthFile = path
			}

			creds, err := ResolveRegistryCredentials(tt.registry, "", "", explicitAuthFile)
			if err != nil {
				t.Fatalf("ResolveRegistryCredentials() error = %v", err)
			}
			if creds == nil {
				t.Fatal("expected credentials from the Docker config")
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(creds.DockerConfig), &got); err != nil {
				t.Fatalf("DockerConfig is not JSON: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("DockerConfig = %s, want only the auths entries", creds.DockerConfig)
			}
		})
	}
}

func TestAuthsOnly_ReportsAnUnparsableFile(t *testing.T) {
	if _, err := authsOnly("not json"); err == nil {
		t.Fatal("authsOnly() error = nil, want the parse error")
	}
}
