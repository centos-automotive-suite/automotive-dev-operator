package registryauth

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// ExtractRegistryCredentials gets registry URL from image references and credentials from env vars.
func ExtractRegistryCredentials(primaryRef, secondaryRef string) (string, string, string) {
	username := os.Getenv("REGISTRY_USERNAME")
	password := os.Getenv("REGISTRY_PASSWORD")

	ref := primaryRef
	if ref == "" {
		ref = secondaryRef
	}
	if ref == "" {
		return os.Getenv("REGISTRY_URL"), username, password
	}

	parts := strings.SplitN(ref, "/", 2)
	if len(parts) > 1 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || parts[0] == "localhost") {
		return parts[0], username, password
	}
	return "", username, password
}

// ValidateRegistryCredentials validates partial env credential configurations.
func ValidateRegistryCredentials(registryURL, username, password string) error {
	if registryURL == "" {
		return nil
	}
	if (username == "") != (password == "") {
		if username == "" {
			return fmt.Errorf("REGISTRY_PASSWORD is set but REGISTRY_USERNAME is missing")
		}
		return fmt.Errorf("REGISTRY_USERNAME is set but REGISTRY_PASSWORD is missing")
	}
	return nil
}

// ResolveRegistryCredentials resolves env or auth-file credentials into API payload format.
// An auth file goes with only its "auths" object: the credential helpers it may name
// (credsStore, credHelpers) don't exist in the build pod, where skopeo and oras would
// try, and fail, to run them.
func ResolveRegistryCredentials(
	registryURL, username, password, explicitAuthFile string,
) (*buildcontract.RegistryCredentials, error) {
	creds, err := resolveRegistryCredentials(registryURL, username, password, explicitAuthFile)
	if err != nil || creds == nil || creds.DockerConfig == "" {
		return creds, err
	}
	auths, err := authsOnly(creds.DockerConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to read the auths entries of the registry auth file: %w", err)
	}
	creds.DockerConfig = auths
	return creds, nil
}

// authsOnly returns an auth file's "auths" object alone, its entries as written.
func authsOnly(content string) (string, error) {
	var authFile struct {
		Auths json.RawMessage `json:"auths"`
	}
	if err := json.Unmarshal([]byte(content), &authFile); err != nil {
		return "", err
	}
	out, err := json.Marshal(authFile)
	return string(out), err
}

// resolveRegistryCredentials resolves env or auth-file credentials, with an auth
// file as written.
func resolveRegistryCredentials(
	registryURL, username, password, explicitAuthFile string,
) (*buildcontract.RegistryCredentials, error) {
	explicitAuthFile = strings.TrimSpace(explicitAuthFile)
	if explicitAuthFile != "" {
		authFileContent, sourcePath, err := LoadAuthFileForRegistry(registryURL, explicitAuthFile)
		if err != nil {
			return nil, err
		}
		clilog.Infof("Using registry credentials from auth file: %s\n", sourcePath)
		return &buildcontract.RegistryCredentials{
			Enabled:      true,
			AuthType:     "docker-config",
			RegistryURL:  registryURL,
			DockerConfig: authFileContent,
		}, nil
	}
	if registryURL == "" {
		if username != "" || password != "" {
			fmt.Fprintln(os.Stderr, "Warning: REGISTRY_USERNAME/REGISTRY_PASSWORD set but no registry URL could be determined.")
			fmt.Fprintln(os.Stderr, "Name the registry in the image reference, set REGISTRY_URL when there is no image reference, or use --registry-auth-file.")
		}
		return nil, nil
	}

	if err := ValidateRegistryCredentials(registryURL, username, password); err != nil {
		return nil, err
	}
	if username != "" && password != "" {
		return &buildcontract.RegistryCredentials{
			Enabled:     true,
			AuthType:    "username-password",
			RegistryURL: registryURL,
			Username:    username,
			Password:    password,
		}, nil
	}

	authFileContent, sourcePath, err := LoadAuthFileForRegistry(registryURL, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %v\n", err)
	}
	if authFileContent == "" {
		return nil, nil
	}

	clilog.Infof("Using registry credentials from auth file: %s\n", sourcePath)
	return &buildcontract.RegistryCredentials{
		Enabled:      true,
		AuthType:     "docker-config",
		RegistryURL:  registryURL,
		DockerConfig: authFileContent,
	}, nil
}
