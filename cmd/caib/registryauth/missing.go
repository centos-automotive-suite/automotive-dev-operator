package registryauth

import (
	"errors"
	"fmt"
	"strings"
)

// UnqualifiedPushError explains a push to pushRef, a reference that names no
// registry, so caib could not look up its credentials.
func UnqualifiedPushError(pushRef string) error {
	return fmt.Errorf(
		"cannot tell which registry %s is on, so caib cannot look up credentials for it; use a full reference such as <registry>/%s, or pass --registry-auth-file",
		pushRef, pushRef,
	)
}

// MissingCredentialsError explains a push to pushRef, on registryURL, for which
// ResolveRegistryCredentials found nothing, listing where caib looked.
func MissingCredentialsError(pushRef, registryURL string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "no registry credentials found for %s to push %s; caib checked:\n", registryURL, pushRef)
	b.WriteString("  --registry-auth-file: not set\n")
	b.WriteString("  REGISTRY_USERNAME and REGISTRY_PASSWORD: not set\n")
	for _, candidate := range FileCandidates() {
		fmt.Fprintf(&b, "  %s: %s\n", candidate, checkAuthFile(candidate, registryURL).describe(registryURL))
	}
	fmt.Fprintf(&b, "Run `podman login %s`, set REGISTRY_USERNAME and REGISTRY_PASSWORD, or pass --registry-auth-file", registryURL)
	return errors.New(b.String())
}

func (c authFileCheck) describe(registryURL string) string {
	switch c.state {
	case authFileAbsent:
		return "not found"
	case authFileDenied:
		return "permission denied"
	case authFileBroken:
		return fmt.Sprintf("unusable: %v", c.err)
	case authFileNoEntry:
		return "no credentials for " + registryURL
	case authFileHelper:
		return fmt.Sprintf("names credential helper %q for %s, which caib cannot use", c.helper, registryURL)
	case authFileMatched:
		return "has credentials for " + registryURL
	}
	panic(fmt.Sprintf("unknown auth file state %d", c.state))
}
