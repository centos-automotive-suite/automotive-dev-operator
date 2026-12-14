package tasks

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// validateConfigScript returns build_image.sh's validate_config with its
// helpers stubbed, followed by a call to it.
func validateConfigScript(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("scripts/build_image.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(data), "\nvalidate_config() {\n")
	body, _, found := strings.Cut(rest, "\n}\n")
	if !ok || !found {
		t.Fatal("validate_config missing")
	}
	return "fail() { echo \"ERROR: $*\"; exit 1; }\nvalidate_boolean() { :; }\nvalidate_container_ref() { :; }\nvalidate_config() {\n" + body + "\n}\nvalidate_config\n"
}

// AIB builds bootc images with aib and package images with aib-dev; a disk
// build converts an existing bootc container.
func TestBuildModes(t *testing.T) {
	script := validateConfigScript(t)
	for mode, valid := range map[string]bool{"bootc": true, "package": true, "disk": true, "image": false} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", script)
			cmd.Env = append(os.Environ(), "BUILD_MODE="+mode, "RESOLVE_ONLY=false", "SECURE_BUILD=false", "REPRODUCIBLE=false",
				"DISTRO=autosd", "TARGET=qemu", "TARGET_ARCH=arm64", "AIB_IMAGE_REF=registry/aib@sha256:example", "HERMETO_IMAGE=registry/hermeto:latest",
				"COMPRESSION=gzip", "CONTAINER_REF=registry/container:latest")
			out, err := cmd.CombinedOutput()
			if (err == nil) != valid || (!valid && !strings.Contains(string(out), "unknown build mode")) {
				t.Fatalf("err=%v output=%s", err, out)
			}
		})
	}
}
