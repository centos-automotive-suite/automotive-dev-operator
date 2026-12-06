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

// authFileContents is an auth file as caib reads it: its text, its auths entries,
// and the credential helpers that explain an entry caib cannot use.
type authFileContents struct {
	authConfigFile
	CredsStore  string            `json:"credsStore"`
	CredHelpers map[string]string `json:"credHelpers"`
	text        []byte
}

func parseAuthFile(content []byte) (authFileContents, error) {
	authFile := authFileContents{text: content}
	err := json.Unmarshal(content, &authFile)
	return authFile, err
}

// credentialHelper returns the credential helper the file names for
// registryURL, picked as Docker does: the one keyed by its exact host, else
// credsStore.
func (f authFileContents) credentialHelper(registryURL string) string {
	if helper := f.CredHelpers[registryURL]; helper != "" {
		return helper
	}
	return f.CredsStore
}

// authFileState is what caib found in an auth file it looked at.
type authFileState int

const (
	authFileAbsent  authFileState = iota // no such file
	authFileDenied                       // no permission to read it
	authFileBroken                       // unreadable, or not an auth file
	authFileNoEntry                      // no credentials for the registry
	authFileHelper                       // leaves the registry to a credential helper, which caib cannot run
	authFileMatched                      // has credentials for the registry
)

// authFileCheck is the outcome of looking for a registry's credentials in one file.
type authFileCheck struct {
	state   authFileState
	err     error  // authFileBroken
	helper  string // authFileHelper
	content []byte // authFileMatched: the file as written
}

func checkAuthFile(path, registryURL string) authFileCheck {
	content, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		return authFileCheck{state: authFileAbsent}
	case os.IsPermission(err):
		return authFileCheck{state: authFileDenied}
	case err != nil:
		return authFileCheck{state: authFileBroken, err: err}
	}
	authFile, err := parseAuthFile(content)
	if err != nil {
		return authFileCheck{state: authFileBroken, err: err}
	}
	return authFile.check(registryURL)
}

// check looks for registryURL's credentials in a parsed auth file.
func (f authFileContents) check(registryURL string) authFileCheck {
	if f.hasRegistryAuth(registryURL) {
		return authFileCheck{state: authFileMatched, content: f.text}
	}
	if helper := f.credentialHelper(registryURL); helper != "" {
		return authFileCheck{state: authFileHelper, helper: helper}
	}
	return authFileCheck{state: authFileNoEntry}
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
		check := authFile.check(registryURL)
		if check.state != authFileMatched {
			return "", "", fmt.Errorf("--registry-auth-file %q: %s", explicitAuthFile, check.describe(registryURL))
		}
		return string(check.content), explicitAuthFile, nil
	}

	var errs []string
	for _, candidate := range FileCandidates() {
		check := checkAuthFile(candidate, registryURL)
		switch check.state {
		case authFileMatched:
			return string(check.content), candidate, nil
		case authFileBroken:
			errs = append(errs, fmt.Sprintf("%s: %v", candidate, check.err))
		}
	}

	if len(errs) > 0 {
		return "", "", fmt.Errorf("failed to inspect registry auth files: %s", strings.Join(errs, "; "))
	}
	return "", "", nil
}
