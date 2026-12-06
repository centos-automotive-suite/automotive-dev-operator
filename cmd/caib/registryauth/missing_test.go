package registryauth

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMissingCredentialsError(t *testing.T) {
	const registry = "push.test.local"
	const pushRef = registry + "/org/os:v1"
	tests := []struct {
		name       string
		content    string // the auth file's content; "" leaves no file
		unreadable bool
		want       string
	}{
		{name: "no file", want: "not found"},
		{name: "unreadable file", content: `{"auths":{"push.test.local":{"auth":"dG9rZW4="}}}`, unreadable: true, want: "permission denied"},
		{name: "not JSON", content: "not json", want: "unusable: invalid character"},
		{name: "other registry", content: `{"auths":{"other.test.local":{"auth":"dG9rZW4="}}}`, want: "no credentials for push.test.local"},
		{
			name:    "registry credential helper",
			content: `{"auths":{"push.test.local":{}},"credsStore":"desktop","credHelpers":{"push.test.local":"secretservice"}}`,
			want:    `names credential helper "secretservice" for push.test.local, which caib cannot use`,
		},
		{
			name:    "credential store",
			content: `{"auths":{"push.test.local":{}},"credsStore":"desktop"}`,
			want:    `names credential helper "desktop" for push.test.local, which caib cannot use`,
		},
		{
			// Docker picks a registry's own helper by its exact host; a URL key is not one.
			name:    "credential helper under a URL key",
			content: `{"auths":{},"credsStore":"desktop","credHelpers":{"https://push.test.local":"pass"}}`,
			want:    `names credential helper "desktop" for push.test.local, which caib cannot use`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unreadable && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("the file stays readable: windows ignores the mode, and root reads any file")
			}
			baseDir := t.TempDir()
			authFile := filepath.Join(baseDir, "auth.json")
			if tt.content != "" {
				mode := os.FileMode(0o600)
				if tt.unreadable {
					mode = 0o000
				}
				if err := os.WriteFile(authFile, []byte(tt.content), mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("REGISTRY_AUTH_FILE", authFile)
			t.Setenv("XDG_RUNTIME_DIR", filepath.Join(baseDir, "runtime"))
			t.Setenv("HOME", filepath.Join(baseDir, "home"))
			t.Setenv("DOCKER_CONFIG", "")

			msg := MissingCredentialsError(pushRef, registry).Error()
			for _, line := range []string{
				"no registry credentials found for push.test.local to push " + pushRef,
				"  --registry-auth-file: not set",
				"  REGISTRY_USERNAME and REGISTRY_PASSWORD: not set",
				"  " + authFile + ": " + tt.want,
				"  " + filepath.Join(baseDir, "runtime", "containers", "auth.json") + ": not found",
				"  " + filepath.Join(baseDir, "home", ".config", "containers", "auth.json") + ": not found",
				"  " + filepath.Join(baseDir, "home", ".docker", "config.json") + ": not found",
				"podman login push.test.local",
			} {
				if !strings.Contains(msg, line) {
					t.Errorf("message lacks %q:\n%s", line, msg)
				}
			}
		})
	}
}

func TestUnqualifiedPushError(t *testing.T) {
	msg := UnqualifiedPushError("org/os:v1").Error()
	for _, want := range []string{"cannot tell which registry org/os:v1 is on", "<registry>/org/os:v1", "--registry-auth-file"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %s", want, msg)
		}
	}
}
