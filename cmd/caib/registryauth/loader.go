// Package registryauth provides helpers for loading registry credentials from auth files.
package registryauth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/registryutil"
)

type authConfigFile struct {
	Auths map[string]authConfigEntry `json:"auths"`
}

type authConfigEntry struct {
	Auth          string `json:"auth"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
}

func parseAuthFile(content []byte) (authConfigFile, error) {
	var authFile authConfigFile
	err := json.Unmarshal(content, &authFile)
	return authFile, err
}

func authEntryHasCredentials(entry authConfigEntry) bool {
	if strings.TrimSpace(entry.Auth) != "" {
		return true
	}
	if strings.TrimSpace(entry.IdentityToken) != "" {
		return true
	}
	return strings.TrimSpace(entry.Username) != "" && strings.TrimSpace(entry.Password) != ""
}

func registryAuthKeyMatches(authKey, registryURL string) bool {
	return registryutil.RegistryHostMatches(authKey, registryURL)
}

func (f authConfigFile) hasRegistryAuth(registryURL string) bool {
	for authKey, entry := range f.Auths {
		if authEntryHasCredentials(entry) && registryAuthKeyMatches(authKey, registryURL) {
			return true
		}
	}
	return false
}

func (f authConfigFile) hasAnyCredentials() bool {
	for _, entry := range f.Auths {
		if authEntryHasCredentials(entry) {
			return true
		}
	}
	return false
}

// FileCandidates returns candidate auth file paths in priority order.
func FileCandidates() []string {
	candidates := make([]string, 0, 5)
	seen := map[string]struct{}{}
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		if _, exists := seen[path]; exists {
			return
		}
		seen[path] = struct{}{}
		candidates = append(candidates, path)
	}

	if authFile := os.Getenv("REGISTRY_AUTH_FILE"); authFile != "" {
		add(authFile)
	}
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		add(filepath.Join(runtimeDir, "containers", "auth.json"))
	}
	add(filepath.Join("/run/containers", strconv.Itoa(os.Getuid()), "auth.json"))

	homeDir, homeErr := os.UserHomeDir()
	if homeErr == nil {
		add(filepath.Join(homeDir, ".config", "containers", "auth.json"))
	}
	// Docker's config comes last, as in containers-auth.json(5).
	if dockerConfig := os.Getenv("DOCKER_CONFIG"); dockerConfig != "" {
		add(filepath.Join(dockerConfig, "config.json"))
	} else if homeErr == nil {
		add(filepath.Join(homeDir, ".docker", "config.json"))
	}
	return candidates
}

// LoadAuthFileForRegistry returns auth-file JSON content that has credentials for registryURL.
// If explicitAuthFile is set, it is required to exist, be valid JSON, and contain matching credentials.
func LoadAuthFileForRegistry(
	registryURL, explicitAuthFile string,
) (authFileContent, sourcePath string, readErr error) {
	explicitAuthFile = strings.TrimSpace(explicitAuthFile)
	if explicitAuthFile != "" {
		content, err := os.ReadFile(explicitAuthFile)
		if err != nil {
			return "", "", fmt.Errorf("failed to read --registry-auth-file %q: %w", explicitAuthFile, err)
		}
		authFile, err := parseAuthFile(content)
		if err != nil {
			return "", "", fmt.Errorf("failed to parse --registry-auth-file %q: %w", explicitAuthFile, err)
		}
		if strings.TrimSpace(registryURL) == "" {
			if !authFile.hasAnyCredentials() {
				return "", "", fmt.Errorf("--registry-auth-file %q does not contain usable credentials", explicitAuthFile)
			}
			return string(content), explicitAuthFile, nil
		}
		if !authFile.hasRegistryAuth(registryURL) {
			return "", "", fmt.Errorf(
				"--registry-auth-file %q does not contain credentials for registry %q",
				explicitAuthFile,
				registryURL,
			)
		}
		return string(content), explicitAuthFile, nil
	}

	var errs []string
	for _, candidate := range FileCandidates() {
		content, err := os.ReadFile(candidate)
		if err != nil {
			if !os.IsNotExist(err) && !os.IsPermission(err) {
				errs = append(errs, fmt.Sprintf("%s: %v", candidate, err))
			}
			continue
		}

		authFile, err := parseAuthFile(content)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", candidate, err))
			continue
		}
		if authFile.hasRegistryAuth(registryURL) {
			return string(content), candidate, nil
		}
	}

	if len(errs) > 0 {
		return "", "", fmt.Errorf("failed to inspect registry auth files: %s", strings.Join(errs, "; "))
	}
	return "", "", nil
}
