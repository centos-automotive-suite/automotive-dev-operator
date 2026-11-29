package registryauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeAuthFile(t *testing.T, filePath string, auths map[string]map[string]string) {
	t.Helper()
	content, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		t.Fatalf("failed to marshal test auth file: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		t.Fatalf("failed to create test auth dir: %v", err)
	}
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatalf("failed to write test auth file: %v", err)
	}
}

func TestLoadAuthFileForRegistry_ExplicitFileMatch(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		"quay.io": {"auth": "explicit-token"},
	})

	content, source, err := LoadAuthFileForRegistry("quay.io", authFile)
	if err != nil {
		t.Fatalf("LoadAuthFileForRegistry() error = %v", err)
	}
	if source != authFile {
		t.Fatalf("source = %q, want %q", source, authFile)
	}
	if !strings.Contains(content, "explicit-token") {
		t.Fatalf("returned content does not include explicit auth token")
	}
}

func TestLoadAuthFileForRegistry_ExplicitFileMissingRegistry(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		"ghcr.io": {"auth": "ghcr-token"},
	})

	_, _, err := LoadAuthFileForRegistry("quay.io", authFile)
	if err == nil {
		t.Fatal("expected error when explicit auth file does not contain registry")
	}
	if want := `--registry-auth-file "` + authFile + `": no credentials for quay.io`; err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestLoadAuthFileForRegistry_ExplicitFileNamesCredentialHelper(t *testing.T) {
	// How Docker Desktop leaves a docker login: an empty entry, the credentials in its store.
	authFile := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(authFile, []byte(`{"auths":{"quay.io":{}},"credsStore":"desktop"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := LoadAuthFileForRegistry("quay.io", authFile)
	want := `--registry-auth-file "` + authFile + `": names credential helper "desktop" for quay.io, which caib cannot use`
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestLoadAuthFileForRegistry_ExplicitFileAllowsEmptyRegistryURL(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		"quay.io": {"auth": "explicit-token"},
	})

	content, source, err := LoadAuthFileForRegistry("", authFile)
	if err != nil {
		t.Fatalf("LoadAuthFileForRegistry() error = %v", err)
	}
	if source != authFile {
		t.Fatalf("source = %q, want %q", source, authFile)
	}
	if !strings.Contains(content, "explicit-token") {
		t.Fatalf("returned content does not include explicit auth token")
	}
}

func TestLoadAuthFileForRegistry_AutoDiscoveryPrefersRegistryAuthFile(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("HOME", t.TempDir())

	baseDir := t.TempDir()
	explicit := filepath.Join(baseDir, "explicit.json")
	xdgAuth := filepath.Join(baseDir, "xdg", "containers", "auth.json")

	writeAuthFile(t, explicit, map[string]map[string]string{
		"preference.test.local": {"auth": "from-registry-auth-file"},
	})
	writeAuthFile(t, xdgAuth, map[string]map[string]string{
		"preference.test.local": {"auth": "from-xdg"},
	})

	t.Setenv("REGISTRY_AUTH_FILE", explicit)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "xdg"))

	content, source, err := LoadAuthFileForRegistry("preference.test.local", "")
	if err != nil {
		t.Fatalf("LoadAuthFileForRegistry() error = %v", err)
	}
	if source != explicit {
		t.Fatalf("source = %q, want %q", source, explicit)
	}
	if !strings.Contains(content, "from-registry-auth-file") {
		t.Fatalf("expected content from REGISTRY_AUTH_FILE, got: %s", content)
	}
}

func TestLoadAuthFileForRegistry_UsesXDGAuthJSONBeforeHome(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("DOCKER_CONFIG", "")

	baseDir := t.TempDir()
	xdgRuntime := filepath.Join(baseDir, "runtime")
	xdgAuth := filepath.Join(xdgRuntime, "containers", "auth.json")
	homeDir := filepath.Join(baseDir, "home")
	homeAuth := filepath.Join(homeDir, ".config", "containers", "auth.json")

	writeAuthFile(t, xdgAuth, map[string]map[string]string{
		"xdg-precedence.test.local": {"auth": "from-xdg"},
	})
	writeAuthFile(t, homeAuth, map[string]map[string]string{
		"xdg-precedence.test.local": {"auth": "from-home"},
	})

	t.Setenv("XDG_RUNTIME_DIR", xdgRuntime)
	t.Setenv("HOME", homeDir)

	content, source, err := LoadAuthFileForRegistry("xdg-precedence.test.local", "")
	if err != nil {
		t.Fatalf("LoadAuthFileForRegistry() error = %v", err)
	}
	if source != xdgAuth {
		t.Fatalf("source = %q, want %q", source, xdgAuth)
	}
	if !strings.Contains(content, "from-xdg") {
		t.Fatalf("expected content from XDG auth.json, got: %s", content)
	}
}

func TestLoadAuthFileForRegistry_DockerConfig(t *testing.T) {
	const registry = "docker-config.test.local"
	podmanAuth := filepath.Join("home", ".config", "containers", "auth.json")
	homeDockerConfig := filepath.Join("home", ".docker", "config.json")
	dockerConfigDir := "docker"
	dockerConfig := filepath.Join(dockerConfigDir, "config.json")

	tests := []struct {
		name         string
		dockerConfig string // DOCKER_CONFIG, relative to the test directory
		files        map[string]string
		want         string // the file chosen, or "" for none
	}{
		{
			name:  "falls back to ~/.docker/config.json",
			files: map[string]string{podmanAuth: "other.test.local", homeDockerConfig: registry},
			want:  homeDockerConfig,
		},
		{
			name:  "prefers podman's auth.json",
			files: map[string]string{podmanAuth: registry, homeDockerConfig: registry},
			want:  podmanAuth,
		},
		{
			name:         "reads config.json in DOCKER_CONFIG",
			dockerConfig: dockerConfigDir,
			files:        map[string]string{dockerConfig: registry},
			want:         dockerConfig,
		},
		{
			name:         "DOCKER_CONFIG replaces ~/.docker",
			dockerConfig: dockerConfigDir,
			files:        map[string]string{dockerConfig: "other.test.local", homeDockerConfig: registry},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseDir := t.TempDir()
			for path, authKey := range tt.files {
				writeAuthFile(t, filepath.Join(baseDir, path), map[string]map[string]string{
					authKey: {"auth": "token-from-" + path},
				})
			}
			t.Setenv("REGISTRY_AUTH_FILE", "")
			t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "runtime"))
			t.Setenv("HOME", filepath.Join(baseDir, "home"))
			t.Setenv("DOCKER_CONFIG", "")
			if tt.dockerConfig != "" {
				t.Setenv("DOCKER_CONFIG", filepath.Join(baseDir, tt.dockerConfig))
			}

			content, source, err := LoadAuthFileForRegistry(registry, "")
			if err != nil {
				t.Fatalf("LoadAuthFileForRegistry() error = %v", err)
			}
			if tt.want == "" {
				if source != "" || content != "" {
					t.Fatalf("expected no match, got source=%q content=%q", source, content)
				}
				return
			}
			if want := filepath.Join(baseDir, tt.want); source != want {
				t.Fatalf("source = %q, want %q", source, want)
			}
			if !strings.Contains(content, "token-from-"+tt.want) {
				t.Fatalf("content does not come from %s: %s", tt.want, content)
			}
		})
	}
}

func TestLoadAuthFileForRegistry_ReportsBrokenCandidates(t *testing.T) {
	baseDir := t.TempDir()
	broken := filepath.Join(baseDir, "broken-auth.json")
	if err := os.WriteFile(broken, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_AUTH_FILE", broken)
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "runtime"))
	t.Setenv("HOME", filepath.Join(baseDir, "home"))

	_, _, err := LoadAuthFileForRegistry("broken.test.local", "")
	if err == nil || !strings.Contains(err.Error(), "failed to inspect registry auth files: "+broken+": invalid character") {
		t.Fatalf("error = %v, want one naming %s", err, broken)
	}
}

func TestLoadAuthFileForRegistry_IgnoresPermissionDeniedCandidates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod permission semantics differ on windows")
	}

	baseDir := t.TempDir()
	unreadable := filepath.Join(baseDir, "unreadable-auth.json")
	writeAuthFile(t, unreadable, map[string]map[string]string{
		"permission-denied.test.local": {"auth": "token"},
	})
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatalf("failed to chmod unreadable auth file: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	t.Setenv("REGISTRY_AUTH_FILE", unreadable)
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "runtime"))
	t.Setenv("HOME", filepath.Join(baseDir, "home"))

	content, source, err := LoadAuthFileForRegistry("permission-denied.test.local", "")
	if err != nil {
		t.Fatalf("LoadAuthFileForRegistry() unexpected error = %v", err)
	}
	if content != "" || source != "" {
		t.Fatalf("expected empty result when only candidate is unreadable, got source=%q content=%q", source, content)
	}
}

func TestLoadAuthFileForRegistry_StrictHostMatch(t *testing.T) {
	t.Setenv("REGISTRY_AUTH_FILE", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", t.TempDir())

	tmpDir := t.TempDir()
	authFile := filepath.Join(tmpDir, "auth.json")
	writeAuthFile(t, authFile, map[string]map[string]string{
		"https://index.docker.io/v1/": {"auth": "dockerhub-token"},
	})

	_, _, err := LoadAuthFileForRegistry("docker.io", authFile)
	if err == nil {
		t.Fatal("expected strict host matching error for non-identical registry host")
	}
	if !strings.Contains(err.Error(), "no credentials for docker.io") {
		t.Fatalf("unexpected error: %v", err)
	}
}
