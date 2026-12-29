package tasks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shellFunction returns the definition of a top-level shell function.
func shellFunction(t *testing.T, scriptPath, name string) string {
	t.Helper()
	data, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(data), "\n"+name+"() {")
	if !ok {
		t.Fatalf("%s: function %s missing", scriptPath, name)
	}
	body, _, ok := strings.Cut(rest, "\n}\n")
	if !ok {
		t.Fatalf("%s: function %s not terminated", scriptPath, name)
	}
	return name + "() {" + body + "\n}\n"
}

// orasStub records every oras invocation and probes registries by host.
const orasStub = `
set -e
ORAS_LOG="$(mktemp)"
detect_registry_protocol() { echo "probe:$1" >&2; echo "--insecure --plain-http"; }
install_oras() { :; }
fail() { echo "FAIL: $*" >&2; exit 1; }
oras() {
  printf 'ORAS' >> "$ORAS_LOG"; printf ' <%s>' "$@" >> "$ORAS_LOG"; printf '\n' >> "$ORAS_LOG"
  case "$1" in
    resolve) echo "sha256:$(printf 'a%.0s' {1..64})" ;;
    discover) echo '{"referrers":[{"digest":"sha256:feed"}]}' ;;
    pull)
      local out=""
      while [ $# -gt 0 ]; do case "$1" in -o|--output) out="$2"; shift ;; esac; shift; done
      mkdir -p "$out"
      tar -czf "$out/sources.tar.gz" -T /dev/null
      echo '{}' > "$out/aib.lock"
      ;;
  esac
}
`

func runOrasScenario(t *testing.T, insecure bool, body string) []string {
	t.Helper()
	cmd := exec.Command("bash", "-c", orasStub+body+"\ncat \"$ORAS_LOG\"")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "INSECURE_REGISTRY="+map[bool]string{true: "true", false: "false"}[insecure])
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	var calls []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "ORAS") {
			calls = append(calls, line)
		}
	}
	if len(calls) == 0 {
		t.Fatalf("no oras calls recorded:\n%s", out)
	}
	if insecure && !strings.Contains(string(out), "probe:registry.local:5000") {
		t.Fatalf("registry of the reference was not probed:\n%s", out)
	}
	return calls
}

func assertInsecureFlags(t *testing.T, calls []string, want bool) {
	t.Helper()
	for _, call := range calls {
		for _, flag := range []string{"<--insecure>", "<--plain-http>"} {
			if has := strings.Contains(call, flag); has != want {
				t.Errorf("%s present=%v, want %v: %s", flag, has, want, call)
			}
		}
	}
}

func TestBuildImageOrasHonorsInsecureRegistry(t *testing.T) {
	common := shellFunction(t, "scripts/common.sh", "oras_tls_args")
	restore := shellFunction(t, "scripts/build_image.sh", "select_single_referrer_digest") +
		shellFunction(t, "scripts/build_image.sh", "restore_sources_if_requested")
	attach := shellFunction(t, "scripts/build_image.sh", "write_container_results")

	for _, insecure := range []bool{true, false} {
		t.Run("restore", func(t *testing.T) {
			dir := t.TempDir()
			body := common + restore + `
RESTORE_SOURCES_REF=registry.local:5000/ns/img:tag
SECURE_BUILD=true
REPRODUCIBLE=false
REGISTRY_AUTH_FILE=
OCI_REFERRER_TYPE_BUILD_SOURCES=sources
OCI_REFERRER_TYPE_AIB_LOCKFILE=lock
AIB_LOCKFILE=` + filepath.Join(dir, "aib.lock") + `
BUILD_DIR=` + dir + `
restore_sources_if_requested
`
			assertInsecureFlags(t, runOrasScenario(t, insecure, body), insecure)
		})
		t.Run("attach", func(t *testing.T) {
			dir := t.TempDir()
			body := common + attach + `
NEEDS_PUSH=true
SECURE_BUILD=true
REPRODUCIBLE=false
REGISTRY_AUTH_FILE=
CONTAINER_PUSH=registry.local:5000/ns/img:tag
CONTAINER_PUSH_DIGEST_FILE=` + filepath.Join(dir, "digest") + `
WORKSPACE_PATH=` + dir + `
AIB_LOCKFILE=` + filepath.Join(dir, "aib.lock") + `
echo sha256:beef > "$CONTAINER_PUSH_DIGEST_FILE"
echo '{}' > "$AIB_LOCKFILE"
echo '{}' > "$WORKSPACE_PATH/hermeto-rpm-bom.json"
aib_lock_has_rpms() { return 0; }
write_result() { :; }
write_container_results
`
			assertInsecureFlags(t, runOrasScenario(t, insecure, body), insecure)
		})
	}
}

func TestSealedOperationOrasProbesReferenceRegistry(t *testing.T) {
	common := shellFunction(t, "scripts/common.sh", "oras_tls_args")
	helpers := shellFunction(t, "scripts/sealed_operation.sh", "oras_pull") +
		shellFunction(t, "scripts/sealed_operation.sh", "oras_push")

	for _, insecure := range []bool{true, false} {
		body := common + helpers + `
ORAS_REGISTRY_CONFIG=
REGISTRY=image-registry.openshift-image-registry.svc:5000
oras_push registry.local:5000/ns/out:tag output.tar.gz
oras_pull registry.local:5000/ns/signed:tag --output signed_extract
`
		assertInsecureFlags(t, runOrasScenario(t, insecure, body), insecure)
	}
}
