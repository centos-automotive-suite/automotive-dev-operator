package tasks

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
)

// The seed is read-only and only the build step mounts it. As with the cache,
// the PipelineRun supplies the volume: an image volume holding the seed, or
// an empty directory.
func TestBuildStepMountsTheSeedReadOnly(t *testing.T) {
	task := GenerateBuildAutomotiveImageTask("test-ns", &BuildConfig{}, "")
	for _, volume := range task.Spec.Volumes {
		if volume.Name == VolumeNameSeed {
			t.Fatalf("the Task declares the seed volume, so the PipelineRun cannot supply it: %+v", volume)
		}
	}
	var mountedBy []string
	for _, step := range task.Spec.Steps {
		for _, mount := range step.VolumeMounts {
			if mount.Name != VolumeNameSeed {
				continue
			}
			mountedBy = append(mountedBy, step.Name)
			if mount.MountPath != SeedMountPath || !mount.ReadOnly {
				t.Errorf("seed mounted at %q read-only=%t, want %q read-only", mount.MountPath, mount.ReadOnly, SeedMountPath)
			}
		}
		if step.Name != PipelineTaskBuildImage {
			continue
		}
		for _, want := range []struct{ name, value string }{
			{"SEED_PATH", SeedMountPath},
			{"SEED_REF", taskParamEnvVar("SEED_REF", "seed-ref").Value},
			{"SEED_PUBLISH_REF", taskParamEnvVar("SEED_PUBLISH_REF", "seed-publish-ref").Value},
			{"SEED_REPOSITORIES", taskParamEnvVar("SEED_REPOSITORIES", "seed-repositories").Value},
			{"SEED_TTL", taskParamEnvVar("SEED_TTL", "seed-ttl").Value},
			{"TASK_SCRIPTS_DIR", "/ado-operator/task-scripts"},
		} {
			if !slices.ContainsFunc(step.Env, func(env corev1.EnvVar) bool { return env.Name == want.name && env.Value == want.value }) {
				t.Errorf("build step env lacks %s=%s", want.name, want.value)
			}
		}
	}
	if !slices.Equal(mountedBy, []string{PipelineTaskBuildImage}) {
		t.Fatalf("seed mounted by steps %v, want only %s", mountedBy, PipelineTaskBuildImage)
	}
	pipeline := GenerateTektonPipeline("automotive-build-pipeline", "test-ns", &BuildConfig{})
	for name, value := range map[string]string{"seed-ref": "", "seed-publish-ref": "", "seed-repositories": "", "seed-ttl": "0"} {
		declared := func(p tektonv1.ParamSpec) bool {
			return p.Name == name && p.Default != nil && p.Default.StringVal == value
		}
		if !slices.ContainsFunc(task.Spec.Params, declared) {
			t.Errorf("task does not declare %s with default %q", name, value)
		}
		if !slices.ContainsFunc(pipeline.Spec.Params, declared) {
			t.Errorf("pipeline does not declare %s with default %q", name, value)
		}
		passed := false
		for _, pipelineTask := range pipeline.Spec.Tasks {
			if pipelineTask.Name != PipelineTaskBuildImage {
				continue
			}
			passed = slices.ContainsFunc(pipelineTask.Params, func(p tektonv1.Param) bool {
				return p.Name == name && p.Value.StringVal == "$(params."+name+")"
			})
		}
		if !passed {
			t.Errorf("pipeline does not pass %s to %s", name, PipelineTaskBuildImage)
		}
	}
}

const (
	seedObject = "1a90219ef661a328acc358d7f857f6e794629bd7f56182e5ce7e3f209b626def"
	seedRPMs   = "5a42babe6542d74e760641899a4c6850639d5c7652318cf4f49aa4e6a8027d09"
	builtTree  = "4d065c25fcd09eb6ac65acb687619d2eff961872aa56432c5e92f59187f543bf"
	staleTree  = "9b3e1f0c6a2d4e8f7a5b3c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f"
)

func writeFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeTools puts pigz, osbuild, aib-dev and skopeo stand-ins on PATH, which
// keep what they do in $TEST_REGISTRY. osbuild --inspect prints the manifest,
// which the tests write with the IDs osbuild would add.
func fakeTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, map[string]string{filepath.Join(dir, "variables"): stockVariables()})
	for tool, script := range map[string]string{
		"osbuild": `[ "$1" = --inspect ] && exec cat "$2"
exit 1`,
		// pigz runs while a build packs its build root. With $TEST_TAG_MOVES
		// another build publishes that image meanwhile.
		"pigz": `touch "$TEST_REGISTRY/packed"
[ -z "$TEST_TAG_MOVES" ] || printf '%s' "$TEST_TAG_MOVES" > "$TEST_REGISTRY/tag"
exec gzip "$@"`,
		// aib-dev logs to stderr and prints the variables of the distro and
		// target, then the RPMs. With $TEST_AIB_FAILS it fails, as without a
		// subscription to the distro's repositories.
		"aib-dev": `printf '%s\n' "$@" > "$TEST_REGISTRY/aib.args"
cat "${@: -1}" > "$TEST_REGISTRY/aib.manifest"
echo "INFO composing" >&2
[ -z "$TEST_AIB_FAILS" ] || { echo "ERROR: no subscription" >&2; exit 1; }
cat "${0%/*}/variables"
echo kernel-6.12.0-1.el10.x86_64`,
		// skopeo reads and pushes the seed's tag with the credentials it is
		// given, unless $TEST_TAG_ERROR or $TEST_PUSH_ERROR refuses it. A push
		// brings the blobs its layout has. A tag never pushed names no image.
		"skopeo": `fail() { echo "Error: $1" >&2; exit 1; }
printf '%s' "$REGISTRY_AUTH_FILE" > "$TEST_REGISTRY/auth"
[ "$(cat "$REGISTRY_AUTH_FILE")" = "credentials for registry" ] || fail "unauthorized: no credentials"
case "$1 $2" in
  "inspect --raw")
    [ -e "$TEST_REGISTRY/tag" ] || : "${TEST_TAG_ERROR:=manifest unknown}"
    [ -z "$TEST_TAG_ERROR" ] || fail "parsing image name \"$3\": reading manifest: $TEST_TAG_ERROR"
    digest=$(cat "$TEST_REGISTRY/tag")
    cat "$TEST_REGISTRY/blobs/${digest#sha256:}" ;;
  "copy --preserve-digests")
    [ -z "$TEST_PUSH_ERROR" ] || fail "writing blob: $TEST_PUSH_ERROR"
    layout="${3#oci:}"
    ls "$layout/blobs/sha256" > "$TEST_REGISTRY/pushed"
    cp "$layout"/blobs/sha256/* "$TEST_REGISTRY/blobs/"
    jq -j '.manifests[0].digest' "$layout/index.json" > "$TEST_REGISTRY/tag" ;;
  *) fail "unexpected arguments: $*" ;;
esac`,
	} {
		path := filepath.Join(dir, tool)
		writeFiles(t, map[string]string{path: "#!/bin/bash\n" + script + "\n"})
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// makeSeed lays out a seed as the image volume shows it: an osbuild store.
func makeSeed(t *testing.T) string {
	t.Helper()
	seed := t.TempDir()
	writeFiles(t, map[string]string{
		filepath.Join(seed, "objects", seedObject, "object.info"):                        "{}",
		filepath.Join(seed, "objects", seedObject, "object.lock"):                        "",
		filepath.Join(seed, "objects", seedObject, "data", "tree", "usr", "bin", "sudo"): "sudo",
		filepath.Join(seed, "objects", seedRPMs, "object.info"):                          "{}",
		filepath.Join(seed, "objects", seedRPMs, "data", "tree", "etc", "os-release"):    "ID=autosd",
	})
	return seed
}

func runSeedScript(t *testing.T, body string, env ...string) string {
	t.Helper()
	functions := "fail() { echo \"ERROR: $*\" >&2; exit 1; }\n" + shellFunctions(t, buildImageScript, "link_seed() {", "\nprepare_build_directory\n")
	cmd := exec.Command("bash", "-c", "set -e -o pipefail\n"+functions+"\n"+body)
	scripts, err := filepath.Abs("scripts")
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(append(os.Environ(), "TASK_SCRIPTS_DIR="+scripts), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seed script failed: %v\n%s", err, out)
	}
	return string(out)
}

// osbuild locks and touches every object it loads, so a build cannot read the
// read-only seed in place. Each seeded object gets its own lock and info in
// the build's store and links its tree from the seed.
func TestLinkSeedLinksEverySeededObject(t *testing.T) {
	seed, build := makeSeed(t), t.TempDir()
	runSeedScript(t, "link_seed", "SEED_REF=registry/builds/aib-seed@sha256:"+strings.Repeat("b", 64), "SEED_PATH="+seed, "BUILD_DIR="+build)
	store := filepath.Join(build, "osbuild_store")
	for _, id := range []string{seedObject, seedRPMs} {
		target, err := os.Readlink(filepath.Join(store, "objects", id, "data"))
		if err != nil || target != filepath.Join(seed, "objects", id, "data") {
			t.Errorf("object %s data links to %q (%v), want the seed's tree", id[:8], target, err)
		}
		lock, err := os.Lstat(filepath.Join(store, "objects", id, "object.lock"))
		if err != nil || !lock.Mode().IsRegular() || lock.Mode().Perm()&0o200 == 0 {
			t.Errorf("object %s has no writable lock of its own: %v %v", id[:8], lock, err)
		}
		if info, err := os.Lstat(filepath.Join(store, "objects", id, "object.info")); err != nil || !info.Mode().IsRegular() {
			t.Errorf("object %s has no info of its own: %v", id[:8], err)
		}
	}
}

// Only a workspace's cache has later builds to use the other trees.
func TestOnlyAWorkspaceCacheSavesMoreThanTheBuildRoot(t *testing.T) {
	asked := []string{"build", "extra-tree-content", "qm_rootfs_base", "qm_rootfs", "data", "rootfs", builtTree}
	args := []string{"--store", "/build/osbuild_store", "--output-directory", "/build/image output"}
	for _, tree := range asked {
		args = append(args, "--checkpoint", tree)
	}
	args = append(args, "--cache-max-size=unlimited", "--export", "image", "/build/image.json")
	script := "set -e -o pipefail\n" + shellFunctions(t, buildImageScript, "link_seed() {", "\nprepare_build_directory\n") +
		shellFunctions(t, buildImageScript, "declare -a COMMON_BUILD_ARGS=(", "\nrun_aib_command() {") + "\n" +
		`printf '%s\n' "${COMMON_BUILD_ARGS[@]}" > "$TEST_DIR/aib"
osbuild "$@"`
	for _, tc := range []struct {
		name, publishRef, persistentCache string
		saved                             []string
		unlimited                         bool
	}{
		{name: "may publish", publishRef: "registry/builds/aib-seed:autosd-amd64-traditional-71077049", saved: []string{"build"}, unlimited: true},
		{name: "may not publish", saved: []string{"build"}},
		{name: "workspace cache", persistentCache: "true", saved: asked, unlimited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			osbuild := filepath.Join(dir, "bin", "osbuild")
			writeFiles(t, map[string]string{osbuild: "#!/bin/bash\nprintf '%s\\n' \"$@\" > \"$TEST_DIR/osbuild\"\n"})
			if err := os.Chmod(osbuild, 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", append([]string{"-c", script, "build_image.sh"}, args...)...)
			cmd.Env = append(os.Environ(), "TEST_DIR="+dir, "OSBUILD_PATH="+osbuild, "PATH="+filepath.Dir(osbuild)+":"+os.Getenv("PATH"),
				"BUILD_DIR="+dir, "SEED_PUBLISH_REF="+tc.publishRef, "USE_PERSISTENT_CACHE="+tc.persistentCache)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build arguments: %v\n%s", err, out)
			}
			lines := func(name string) []string {
				raw, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
			}
			want := slices.Clone(args[:4])
			for _, tree := range tc.saved {
				want = append(want, "--checkpoint", tree)
			}
			want = append(want, args[4+2*len(asked):]...)
			if got := lines("osbuild"); !slices.Equal(got, want) {
				t.Errorf("osbuild ran with %q, want %q", got, want)
			}
			if got := slices.Contains(lines("aib"), "--cache-max-size=unlimited"); got != tc.unlimited {
				t.Errorf("osbuild may save trees at all: %t, want %t", got, tc.unlimited)
			}
		})
	}
}

// osbuildStoreHarness stubs aib to run osbuild with the size it is given, and
// not at all for a builder that is up to date.
const osbuildStoreHarness = `
PREPARES_BUILDER="$TEST_PREPARES_BUILDER"
PULLS_BUILDER="$TEST_PREPARES_BUILDER"
SECURE_BUILD="$TEST_SECURE_BUILD"
aib() {
  local arg run=image
  local -a size=()
  for arg; do
    case "$arg" in
      build-builder) run=builder ;;
      --if-needed) [ "$SCENARIO" != unchanged ] || return 0 ;;
      --cache-max-size=*) size=("$arg") ;;
    esac
  done
  printf 'sha256:%064d' 0 > "$TEST_DIR/local"
  env RUN="$run" osbuild --checkpoint build --checkpoint rootfs "${size[@]}" image.json
}
pull_registry_image() {
  [ "$SCENARIO" != pull-fails-once ] || [ -e "$TEST_DIR/pulled" ] || { touch "$TEST_DIR/pulled"; return 1; }
}
`

// fakeOsbuild records what each run makes and saves. Like osbuild, it saves
// trees only in a store that was given a size, by this run or an earlier one.
const fakeOsbuild = `#!/bin/bash
store="$TEST_DIR/build/osbuild_store"
mkdir -p "$store/objects"
asked=() makes="" saves=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --checkpoint) asked+=("$2"); shift ;;
    --cache-max-size=*) touch "$store/size" ;;
  esac
  shift
done
[ -e "$store/objects/build" ] || makes=" makes build,"
for tree in "${asked[@]}"; do
  [ "$tree" = build ] || tree="$RUN-$tree"
  if [ -e "$store/size" ] && mkdir "$store/objects/$tree" 2>/dev/null; then saves+=" $tree"; fi
done
echo "$RUN$makes saves${saves:- nothing}" >> "$TEST_DIR/runs"
`

// The image reuses the build root the builder's run saved, unless the build is
// secure or reproducible.
func TestBuilderAndImageShareTheBuildRoot(t *testing.T) {
	const (
		upToDate = "unchanged"
		built    = "missing"
		rebuilt  = "pull-fails-once"

		builderSaves  = "builder makes build, saves build"
		builderDrops  = "builder makes build, saves nothing"
		builderReuses = "builder saves nothing"
		imageDrops    = "image makes build, saves nothing"
		imageReuses   = "image saves nothing"
		imageSavesAll = "image makes build, saves build image-rootfs"
	)
	for _, tc := range []struct {
		builder                        string // the scenario, or "" for a build that prepares none
		persistent, publishes, seedHit bool
		secure, reproducible           bool
		sized                          bool // an earlier build gave the store a size
		want                           []string
	}{
		{want: []string{imageDrops}},
		{publishes: true, want: []string{"image makes build, saves build"}},
		{publishes: true, seedHit: true, want: []string{imageReuses}},
		{builder: upToDate, want: []string{imageDrops}},
		{builder: upToDate, publishes: true, want: []string{"image makes build, saves build"}},
		{builder: upToDate, publishes: true, seedHit: true, want: []string{imageReuses}},
		{builder: built, want: []string{builderSaves, imageReuses}},
		{builder: built, publishes: true, want: []string{builderSaves, imageReuses}},
		{builder: built, publishes: true, seedHit: true, want: []string{builderReuses, imageReuses}},
		{builder: rebuilt, want: []string{builderSaves, builderReuses, imageReuses}},
		{builder: rebuilt, publishes: true, want: []string{builderSaves, builderReuses, imageReuses}},
		{persistent: true, want: []string{imageSavesAll}},
		{persistent: true, publishes: true, want: []string{imageSavesAll}},
		{persistent: true, builder: upToDate, want: []string{imageSavesAll}},
		{persistent: true, builder: upToDate, publishes: true, want: []string{imageSavesAll}},
		{persistent: true, builder: built, want: []string{builderSaves, "image saves image-rootfs"}},
		{persistent: true, builder: built, publishes: true, want: []string{builderSaves, "image saves image-rootfs"}},
		{persistent: true, builder: rebuilt, want: []string{builderSaves, builderReuses, "image saves image-rootfs"}},
		{persistent: true, builder: rebuilt, publishes: true, want: []string{builderSaves, builderReuses, "image saves image-rootfs"}},
		{persistent: true, sized: true, builder: built, want: []string{builderSaves, "image saves image-rootfs"}},

		{secure: true, builder: upToDate, want: []string{imageDrops}},
		{reproducible: true, builder: upToDate, want: []string{imageDrops}},
		{secure: true, builder: built, want: []string{builderDrops, imageDrops}},
		{reproducible: true, builder: built, want: []string{builderDrops, imageDrops}},
		{secure: true, reproducible: true, builder: built, want: []string{builderDrops, imageDrops}},
		{secure: true, builder: rebuilt, want: []string{builderDrops, builderDrops, imageDrops}},
		{reproducible: true, builder: rebuilt, want: []string{builderDrops, builderDrops, imageDrops}},
		{persistent: true, secure: true, builder: built, want: []string{builderDrops, imageSavesAll}},
		{persistent: true, reproducible: true, builder: built, want: []string{builderDrops, imageSavesAll}},
		{persistent: true, secure: true, builder: rebuilt, want: []string{builderDrops, builderDrops, imageSavesAll}},
		{persistent: true, reproducible: true, builder: rebuilt, want: []string{builderDrops, builderDrops, imageSavesAll}},
		{persistent: true, sized: true, secure: true, builder: built, want: []string{builderSaves, "image saves image-rootfs"}},
		{persistent: true, sized: true, reproducible: true, builder: built, want: []string{builderSaves, "image saves image-rootfs"}},
	} {
		t.Run(fmt.Sprintf("builder=%s,persistent=%t,sized=%t,publishes=%t,seedHit=%t,secure=%t,reproducible=%t",
			tc.builder, tc.persistent, tc.sized, tc.publishes, tc.seedHit, tc.secure, tc.reproducible), func(t *testing.T) {
			dir := t.TempDir()
			seed, osbuild := filepath.Join(dir, "seed"), filepath.Join(dir, "bin", "osbuild")
			writeFiles(t, map[string]string{
				osbuild: fakeOsbuild,
				filepath.Join(seed, "objects", "build", "object.info"):          "{}",
				filepath.Join(seed, "objects", "build", "data", "tree", "sudo"): "sudo",
			})
			if err := os.Chmod(osbuild, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.sized {
				writeFiles(t, map[string]string{filepath.Join(dir, "build", "osbuild_store", "size"): ""})
			}
			script := strings.Replace(builderCacheTestScript(t, "build", dir), builderCacheHarness, builderCacheHarness+osbuildStoreHarness, 1)
			script = strings.Replace(script, "\nprepare_builder_if_needed\n", "\nlink_seed\nprepare_builder_if_needed\n", 1) +
				shellFunctions(t, buildImageScript, "declare -a COMMON_BUILD_ARGS=(", "\nrun_aib_command() {") +
				"\naib --verbose build \"${COMMON_BUILD_ARGS[@]}\"\n"
			env := map[string]string{
				"TEST_DIR": dir, "RESULT_PATH": filepath.Join(dir, "result"), "SCENARIO": tc.builder,
				"TEST_PREPARES_BUILDER": strconv.FormatBool(tc.builder != ""), "REBUILD_BUILDER": "false", "BUILDER_CACHE_POLICY": "validate",
				"TEST_SECURE_BUILD": strconv.FormatBool(tc.secure), "REPRODUCIBLE": strconv.FormatBool(tc.reproducible),
				"USE_PERSISTENT_CACHE": strconv.FormatBool(tc.persistent), "SEED_REF": "", "SEED_PUBLISH_REF": "", "SEED_PATH": seed,
				"OSBUILD_PATH": osbuild, "PATH": filepath.Dir(osbuild) + ":" + os.Getenv("PATH"),
			}
			if tc.publishes {
				env["SEED_PUBLISH_REF"] = "registry/builds/aib-seed:autosd-amd64-bootc-71077049"
			}
			if tc.seedHit {
				env["SEED_REF"] = "registry/builds/aib-seed@sha256:" + strings.Repeat("b", 64)
			}
			cmd := exec.Command("bash", "-c", script)
			cmd.Env = os.Environ()
			for name, value := range env {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build failed: %v\n%s", err, out)
			}
			runs, err := os.ReadFile(filepath.Join(dir, "runs"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Split(strings.TrimSuffix(string(runs), "\n"), "\n"); !slices.Equal(got, tc.want) {
				t.Errorf("osbuild runs:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
			}
		})
	}
}

// distroRepo is the repository the distro defines for the test builds.
const distroRepo = "https://autosd.example.com/AutoSD/x86_64/os/"

// laterTrees are the pipelines a build's manifest runs after its build
// pipeline, the key pipelines among them, by the ID of the tree each makes.
var laterTrees = func() map[string]string {
	trees := map[string]string{}
	for _, name := range []string{"build-keys", "rootfs", "data", "extra-tree-content"} {
		sum := sha256.Sum256([]byte(name))
		trees[name] = hex.EncodeToString(sum[:])
	}
	return trees
}()

// targetRepo is the repository the target adds for the test builds.
const targetRepo = "https://download.copr.fedorainfracloud.org/results/@centos-automotive-sig/rpi-board-support/epel-10-x86_64/"

// stockVariables is what AIB's --dump-variables prints for the test builds'
// distro and target: the repositories of both, a repository the host's
// subscription provides, which has no URL, and variables that name no
// repository of the distro or target.
func stockVariables() string {
	variables, _ := json.MarshalIndent(map[string]any{
		"arch": "x86_64",
		"distro_repos": []any{
			map[string]any{"id": "autosd", "baseurl": distroRepo, "priority": 10},
			map[string]any{"id": "rhivos", "system-repo": true},
		},
		"distro_devel_repos": []any{},
		"distro_debug_repos": []any{map[string]any{"id": "autosd-debug", "baseurl": "https://autosd.example.com/AutoSD/x86_64/debug/"}},
		"target_repos":       []any{map[string]any{"id": "rpi-board-support", "baseurl": targetRepo, "priority": 1}},
		"target_build_repos": []any{},
		"extra_repos":        []any{},
		"build_repos":        []any{map[string]any{"id": "autosd", "baseurl": distroRepo}},
	}, "", "  ")
	return string(variables) + "\n"
}

// osbuildManifest is the part of an osbuild manifest the seed steps read.
type osbuildManifest struct {
	Version   string            `json:"version"`
	Pipelines []osbuildPipeline `json:"pipelines"`
	Sources   map[string]struct {
		Items map[string]any `json:"items"`
	} `json:"sources"`
}

type osbuildPipeline struct {
	Name   string         `json:"name"`
	Stages []osbuildStage `json:"stages,omitempty"`
}

type osbuildStage struct {
	Type   string                  `json:"type"`
	ID     string                  `json:"id"`
	Inputs map[string]osbuildInput `json:"inputs,omitempty"`
}

type osbuildInput struct {
	Origin     string         `json:"origin"`
	References map[string]any `json:"references"`
}

// withFile has the first stage of a pipeline in a build's manifest take a file
// from a source of the given kind.
func withFile(t *testing.T, build, pipeline, kind string, item any) {
	t.Helper()
	path := filepath.Join(build, "image.json")
	var manifest osbuildManifest
	if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatalf("image.json: %v", err)
	}
	name := "sha256:" + strings.Repeat("f", 64)
	source := manifest.Sources[kind]
	if source.Items == nil {
		source.Items = map[string]any{}
	}
	source.Items[name] = item
	manifest.Sources[kind] = source
	i := slices.IndexFunc(manifest.Pipelines, func(p osbuildPipeline) bool { return p.Name == pipeline })
	manifest.Pipelines[i].Stages[0].Inputs["packages"].References[name] = map[string]any{}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, map[string]string{path: string(raw)})
}

// builtStore is a build directory after osbuild ran: the manifest, as osbuild
// --inspect shows it, and the store. The build pipeline installs a package of
// the distro and a file AIB brings; the rootfs pipeline also installs one from
// a repository of the build's own; the kernel's key pipeline has no stages, as
// in a build that signs nothing. The store holds the build root, named by
// the build pipeline's last stage, the trees of the pipelines after it, the
// key pipelines' among them, a tree an earlier seed brought, and the packages.
func builtStore(t *testing.T, buildRoot string) string {
	t.Helper()
	build := t.TempDir()
	store := filepath.Join(build, "osbuild_store")
	files := map[string]string{
		filepath.Join(store, "objects", buildRoot, "object.info"):                        "{}",
		filepath.Join(store, "objects", buildRoot, "data", "tree", "usr", "bin", "sudo"): "sudo built for " + t.Name(),
		filepath.Join(store, "objects", staleTree, "object.info"):                        "{}",
		filepath.Join(store, "objects", staleTree, "data", "tree", "etc", "os-release"):  "ID=old",
		filepath.Join(store, "sources", "org.osbuild.files", "sha256:aa"):                "sudo",
		filepath.Join(store, "sources", "org.osbuild.files", "sha256:bb"):                "mine",
	}
	install := func(id string, packages ...string) osbuildStage {
		references := map[string]any{}
		for _, name := range packages {
			references[name] = map[string]any{}
		}
		return osbuildStage{Type: "org.osbuild.rpm", ID: id, Inputs: map[string]osbuildInput{"packages": {Origin: "org.osbuild.source", References: references}}}
	}
	helper := map[string]osbuildInput{"inlinefile": {Origin: "org.osbuild.source", References: map[string]any{"sha256:ee": map[string]any{}}}}
	manifest := map[string]any{
		"version": "2",
		"sources": map[string]any{
			"org.osbuild.curl": map[string]any{"items": map[string]any{
				"sha256:aa": distroRepo + "Packages/sudo-1.9.15-1.el10.x86_64.rpm",
				"sha256:bb": "https://mine.example.com/rpms/mine-1-1.x86_64.rpm",
			}},
			"org.osbuild.inline": map[string]any{"items": map[string]any{"sha256:ee": map[string]any{"encoding": "base64", "data": ""}}},
		},
	}
	pipelines := []osbuildPipeline{{Name: "kernel-keys"}, {Name: "build", Stages: []osbuildStage{
		install(strings.Repeat("0", 64), "sha256:aa"),
		{Type: "org.osbuild.copy", ID: strings.Repeat("1", 64), Inputs: helper},
		{Type: "org.osbuild.mkdir", ID: buildRoot},
	}}}
	for _, name := range slices.Sorted(maps.Keys(laterTrees)) {
		pipelines = append(pipelines, osbuildPipeline{Name: name, Stages: []osbuildStage{install(laterTrees[name], "sha256:aa", "sha256:bb")}})
		files[filepath.Join(store, "objects", laterTrees[name], "object.info")] = "{}"
		files[filepath.Join(store, "objects", laterTrees[name], "data", "tree", name)] = "made by " + name
	}
	manifest["pipelines"] = pipelines
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	files[filepath.Join(build, "image.json")] = string(raw)
	writeFiles(t, files)
	if err := os.Chmod(filepath.Join(store, "objects", buildRoot, "data", "tree", "usr", "bin", "sudo"), 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	return build
}

// seedRegistry is a registry with one tag, as the skopeo stand-in keeps it:
// the blobs of every image pushed to it and the digest the tag names.
type seedRegistry struct{ dir string }

func newSeedRegistry(t *testing.T) seedRegistry {
	t.Helper()
	registry := seedRegistry{dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(registry.dir, "blobs"), 0o755); err != nil {
		t.Fatal(err)
	}
	return registry
}

// read is what the stand-ins kept under name, or "" for nothing.
func (r seedRegistry) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

// point has the tag name the image with digest, or none for "".
func (r seedRegistry) point(t *testing.T, digest string) {
	t.Helper()
	if digest != "" {
		writeFiles(t, map[string]string{filepath.Join(r.dir, "tag"): digest})
	} else if err := os.RemoveAll(filepath.Join(r.dir, "tag")); err != nil {
		t.Fatal(err)
	}
}

// add stores a blob and returns its digest.
func (r seedRegistry) add(t *testing.T, data string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(data))
	name := hex.EncodeToString(sum[:])
	writeFiles(t, map[string]string{filepath.Join(r.dir, "blobs", name): data})
	return "sha256:" + name
}

func (r seedRegistry) blob(t *testing.T, digest string) string {
	t.Helper()
	data := r.read(t, filepath.Join("blobs", strings.TrimPrefix(digest, "sha256:")))
	if sum := sha256.Sum256([]byte(data)); "sha256:"+hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("the registry does not hold blob %q", digest)
	}
	return data
}

type seedImage struct {
	Config struct{ Digest string }
	Layers []struct {
		MediaType, Digest string
		Size              int64
		Annotations       map[string]string
	}
	Annotations map[string]string
}

// layers lists an image's build roots, in order, and the layer of each.
func (i seedImage) layers() (roots []string, digests map[string]string) {
	digests = map[string]string{}
	for _, layer := range i.Layers {
		root := layer.Annotations["automotive.sdv.cloud.redhat.com/build-root"]
		roots = append(roots, root)
		digests[root] = layer.Digest
	}
	return roots, digests
}

// image is the image the tag names. It must be one a node can pull: the
// registry holds every layer, and the config lists what each unpacks to.
func (r seedRegistry) image(t *testing.T) seedImage {
	t.Helper()
	var image seedImage
	if err := json.Unmarshal([]byte(r.blob(t, r.read(t, "tag"))), &image); err != nil {
		t.Fatal(err)
	}
	var config struct {
		Architecture string
		RootFS       struct {
			DiffIDs []string `json:"diff_ids"`
		}
	}
	if err := json.Unmarshal([]byte(r.blob(t, image.Config.Digest)), &config); err != nil || config.Architecture != "amd64" || len(config.RootFS.DiffIDs) != len(image.Layers) {
		t.Fatalf("config: %v %+v for %d layers", err, config, len(image.Layers))
	}
	for i, layer := range image.Layers {
		data := r.blob(t, layer.Digest)
		gz, err := gzip.NewReader(strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, gz); err != nil {
			t.Fatal(err)
		}
		if diffID := "sha256:" + hex.EncodeToString(hash.Sum(nil)); layer.MediaType != "application/vnd.oci.image.layer.v1.tar+gzip" || layer.Size != int64(len(data)) || diffID != config.RootFS.DiffIDs[i] {
			t.Errorf("layer %d = %+v with diff ID %s, want %d bytes with diff ID %s", i, layer, config.RootFS.DiffIDs[i], len(data), diffID)
		}
	}
	return image
}

// mount shows the image the tag names as an image volume does.
func (r seedRegistry) mount(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, layer := range r.image(t).Layers {
		blob := filepath.Join(r.dir, "blobs", strings.TrimPrefix(layer.Digest, "sha256:"))
		if out, err := exec.Command("tar", "-C", dir, "-xpzf", blob).CombinedOutput(); err != nil {
			t.Fatalf("unpack %s: %v\n%s", layer.Digest, err, out)
		}
	}
	return dir
}

// seedReport is what a build reports about its seed.
type seedReport struct {
	Result      string
	Publication struct{ Result, Image, Message string }
}

const seedRepo = "registry/builds/aib-seed"

// publish runs a build's last seed step, once osbuild ran in build, with the
// seed the build was given at mount, or "" for none. It returns what the build
// reports and logs. A tag expires a day after the last build published to it.
func (r seedRegistry) publish(t *testing.T, build, mount string, env ...string) (seedReport, string) {
	t.Helper()
	for _, name := range []string{"packed", "pushed", "auth"} {
		if err := os.RemoveAll(filepath.Join(r.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	ref := seedRepo + "@sha256:" + strings.Repeat("b", 64)
	if mount == "" {
		ref, mount = "", t.TempDir()
	}
	before, err := os.ReadDir(build)
	if err != nil {
		t.Fatal(err)
	}
	log := runSeedScript(t, `log_elapsed() { :; }
create_service_account_auth() {
  [ -z "$TEST_AUTH_ERROR" ] || { echo "$TEST_AUTH_ERROR" >&2; return 1; }
  printf 'credentials for %s' "$1" > "$2"
}
SEED_OUTCOME=null
publish_seed
printf '%s' "$SEED_OUTCOME" > "$TEST_REGISTRY/report"`, append([]string{
		"SEED_PUBLISH_REF=" + seedRepo + ":autosd-amd64-traditional-71077049", "SEED_REF=" + ref, "SEED_PATH=" + mount, "SEED_REPOSITORIES=", "SEED_TTL=86400",
		"BUILD_DIR=" + build, "DISTRO=autosd", "TARGET=rpi4", "ARCH=x86_64", "TEST_REGISTRY=" + r.dir, "PATH=" + fakeTools(t) + ":" + os.Getenv("PATH")}, env...)...)
	var report seedReport
	if raw := r.read(t, "report"); json.Unmarshal([]byte(raw), &report) != nil {
		t.Fatalf("seed report %q\n%s", raw, log)
	}
	if after, err := os.ReadDir(build); err != nil || len(after) != len(before) {
		t.Errorf("the seed step left files in the build directory: %v, %v", after, err)
	}
	if auth := r.read(t, "auth"); auth != "" {
		if _, err := os.Stat(auth); !os.IsNotExist(err) {
			t.Errorf("the seed step left the registry's credentials: %v", err)
		}
	}
	return report, log
}

// A build reports whether the seed it was given held its build root: the tree
// of its manifest's build pipeline, which osbuild names by the pipeline's last
// stage and loads from the store instead of building. A build whose seed held
// it has nothing to publish and leaves the registry alone. One whose seed did
// not, or that was given none, publishes it. A build that does not use the
// shared cache does neither.
func TestSeedReport(t *testing.T) {
	registry := newSeedRegistry(t)
	first, log := registry.publish(t, builtStore(t, seedObject), "")
	if first.Result != "" || first.Publication.Result != "Published" {
		t.Fatalf("report without a seed = %+v, want the build root published\n%s", first, log)
	}
	seed, published := registry.mount(t), registry.read(t, "tag")

	hit, log := registry.publish(t, builtStore(t, seedObject), seed)
	if hit != (seedReport{Result: "Hit"}) || registry.read(t, "auth") != "" || registry.read(t, "tag") != published {
		t.Errorf("report with the build root in the seed = %+v, want only Hit and the registry left alone\n%s", hit, log)
	}

	other := builtStore(t, strings.Repeat("c", 64))
	if _, log := registry.publish(t, other, seed, "SEED_PUBLISH_REF="); registry.read(t, "report") != "null" || registry.read(t, "auth") != "" {
		t.Errorf("report without the shared cache = %s, want null and the registry left alone\n%s", registry.read(t, "report"), log)
	}
	if miss, log := registry.publish(t, other, seed); miss.Result != "Miss" || miss.Publication.Result != "Published" {
		t.Errorf("report with another build root in the seed = %+v, want Miss and the build root published\n%s", miss, log)
	}
}

// A seed is an OCI image that lays out an osbuild store with the build root,
// the tree of osbuild's build pipeline, as a layer of its own. No other tree is
// ever published, the key pipelines' least of all, nor the packages, which a
// build downloads in seconds. Setuid bits survive.
func TestPublishSeedHoldsOnlyTheBuildRoot(t *testing.T) {
	registry := newSeedRegistry(t)
	start := time.Now().Truncate(time.Second)
	report, log := registry.publish(t, builtStore(t, seedObject), "")
	if want := seedRepo + "@" + registry.read(t, "tag"); report.Publication.Image != want || report.Publication.Message != "" {
		t.Fatalf("publication = %+v, want the pushed image %s\n%s", report.Publication, want, log)
	}
	image := registry.image(t)
	if roots, _ := image.layers(); !slices.Equal(roots, []string{seedObject}) {
		t.Errorf("layers = %q, want one with the build root", roots)
	}
	if published, err := time.Parse(time.RFC3339, image.Annotations["org.opencontainers.image.created"]); err != nil || published.Before(start) || published.After(time.Now()) {
		t.Errorf("published at %s (%v), want now", published, err)
	}
	mount := registry.mount(t)
	var got []string
	if err := filepath.WalkDir(mount, func(path string, _ fs.DirEntry, err error) error {
		if path != mount {
			got = append(got, strings.TrimPrefix(path, mount+"/"))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tree := "objects/" + seedObject
	want := []string{"objects", tree, tree + "/data", tree + "/data/tree", tree + "/data/tree/usr", tree + "/data/tree/usr/bin", tree + "/data/tree/usr/bin/sudo", tree + "/object.info"}
	if !slices.Equal(got, want) {
		t.Errorf("the seed holds %q, want %q", got, want)
	}
	if info, err := os.Stat(filepath.Join(mount, tree, "data", "tree", "usr", "bin", "sudo")); err != nil || info.Mode() != 0o755|os.ModeSetuid {
		t.Errorf("sudo = %v (%v), want it setuid", info, err)
	}
}

// Each build that misses adds its build root to those of the tag, so one tag
// holds the build roots of builds with other packages, such as QM's or another
// target's. The seed keeps the four most recently published. A layer it keeps
// is named by digest and not pushed again, so the registry and the nodes that
// pulled it keep it, and kept layers come first, in their order, so a node
// reuses the layers it unpacked.
func TestPublishSeedKeepsTheNewestBuildRoots(t *testing.T) {
	registry := newSeedRegistry(t)
	var published []string
	before := map[string]string{}
	for i := range 6 {
		root := strings.Repeat(strconv.Itoa(i+1), 64)
		published = append(published, root)
		if report, log := registry.publish(t, builtStore(t, root), ""); report.Publication.Result != "Published" {
			t.Fatalf("build %d: publication = %+v, want Published\n%s", i+1, report.Publication, log)
		}
		roots, layers := registry.image(t).layers()
		if want := published[max(0, len(published)-4):]; !slices.Equal(roots, want) {
			t.Fatalf("build %d: the seed holds build roots %q, want the newest four, newest last: %q", i+1, roots, want)
		}
		for _, kept := range roots[:len(roots)-1] {
			if layers[kept] != before[kept] || strings.Contains(registry.read(t, "pushed"), strings.TrimPrefix(layers[kept], "sha256:")) {
				t.Errorf("build %d: build root %.8s has layer %s, want %s, not pushed again", i+1, kept, layers[kept], before[kept])
			}
		}
		before = layers
	}
}

// Builds of one tag run at the same time, so a build adds to what the tag
// holds when it pushes, not to the seed it started from, and drops no build
// root that another build published meanwhile. It publishes nothing when the
// tag has its own build root by then, and only packs it when the tag lacks it.
// An expired tag, which no build is given, counts as empty: its next seed
// keeps none of its build roots. Only the tag's age when the build publishes
// counts, not whether the build was given a seed.
func TestPublishSeedAddsToTheTagAsItIs(t *testing.T) {
	const own = seedObject
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	registry := newSeedRegistry(t)
	// seeded is the image a tag names after builds published these roots.
	seeded := func(roots ...string) string {
		registry.point(t, "")
		for _, root := range roots {
			if report, log := registry.publish(t, builtStore(t, root), ""); report.Publication.Result != "Published" {
				t.Fatalf("publication of %.8s = %+v\n%s", root, report.Publication, log)
			}
		}
		return registry.read(t, "tag")
	}
	// aged is the same image, published that long ago.
	aged := func(digest string, age time.Duration) string {
		var image map[string]any
		if err := json.Unmarshal([]byte(registry.blob(t, digest)), &image); err != nil {
			t.Fatal(err)
		}
		image["annotations"].(map[string]any)["org.opencontainers.image.created"] = time.Now().Add(-age).UTC().Format(time.RFC3339)
		data, err := json.Marshal(image)
		if err != nil {
			t.Fatal(err)
		}
		return registry.add(t, string(data))
	}
	expired := func(digest string) string { return aged(digest, 25*time.Hour) }
	onlyA, onlyB, both, ownToo, onlyOwn := seeded(a), seeded(b), seeded(a, b), seeded(a, own), seeded(own)
	noSeed := registry.add(t, `{"schemaVersion":2,"layers":[{"digest":"sha256:cc","size":2}]}`)
	for _, tc := range []struct {
		name string
		// given is whether the build was given a seed, which lacked its build
		// root.
		given bool
		// tag is the image the tag names when the build ends, and moves the
		// one another build has it name while this build packs.
		tag, moves string
		env        []string
		packed     bool
		// want is the build roots the tag holds after the build published, or
		// nil when it has nothing to publish.
		want []string
	}{
		{name: "never pushed", packed: true, want: []string{own}},
		{name: "another build root", tag: onlyA, packed: true, want: []string{a, own}},
		{name: "another build published while this one packed", tag: onlyA, moves: both, packed: true, want: []string{a, b, own}},
		{name: "another build published the first while this one packed", moves: onlyB, packed: true, want: []string{b, own}},
		{name: "own build root", tag: onlyOwn},
		{name: "own build root and another", tag: ownToo},
		// As when another build published after the controller found no seed to
		// give this one, which then waited.
		{name: "another build root from hours ago", tag: aged(onlyA, 23*time.Hour), packed: true, want: []string{a, own}},
		{name: "own build root and another from hours ago", tag: aged(ownToo, 23*time.Hour)},
		{name: "another build published the own while this one packed", tag: onlyA, moves: ownToo, packed: true},
		{name: "own build root, expired", tag: expired(onlyOwn), packed: true, want: []string{own}},
		{name: "own build root and another, expired", tag: expired(ownToo), packed: true, want: []string{own}},
		{name: "another build root, expired", tag: expired(onlyA), packed: true, want: []string{own}},
		{name: "another build root, expired after the build was given the seed", given: true, tag: expired(onlyA), packed: true, want: []string{own}},
		{name: "another build published to the expired tag while this one packed", tag: expired(onlyA), moves: onlyB, packed: true, want: []string{b, own}},
		{name: "a TTL below a second", tag: aged(onlyA, time.Hour), env: []string{"SEED_TTL=0.5"}, packed: true, want: []string{own}},
		{name: "another build root, expiry off", tag: expired(onlyA), env: []string{"SEED_TTL=0"}, packed: true, want: []string{a, own}},
		{name: "own build root and another, expiry off", tag: expired(ownToo), env: []string{"SEED_TTL=0"}},
		{name: "an image that is no seed", tag: noSeed, packed: true, want: []string{own}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry.point(t, tc.tag)
			mount := ""
			if tc.given {
				mount = t.TempDir()
			}
			report, log := registry.publish(t, builtStore(t, own), mount, append(tc.env, "TEST_TAG_MOVES="+tc.moves)...)
			if packed := exists(t, filepath.Join(registry.dir, "packed")); packed != tc.packed {
				t.Errorf("packed the build root: %t, want %t", packed, tc.packed)
			}
			// skopeo's error for a tag never pushed is how every seed starts.
			if strings.Contains(log, "WARNING") || strings.Contains(log, "manifest unknown") {
				t.Errorf("the build warns:\n%s", log)
			}
			if tc.want == nil {
				if report.Publication.Result != "AlreadyPublished" || report.Publication.Image != "" || registry.read(t, "pushed") != "" {
					t.Fatalf("publication = %+v, want AlreadyPublished and nothing pushed\n%s", report.Publication, log)
				}
				return
			}
			if report.Publication.Result != "Published" {
				t.Fatalf("publication = %+v, want Published\n%s", report.Publication, log)
			}
			if roots, _ := registry.image(t).layers(); !slices.Equal(roots, tc.want) {
				t.Errorf("the tag holds build roots %q, want %q", roots, tc.want)
			}
		})
	}
}

// maxSeedMessage bounds why a build did not publish, so that a long source
// URL cannot push the build step's results past Tekton's limit.
const maxSeedMessage = 256

// The image is built before the seed is published, so whatever keeps a build
// from publishing leaves the build as it was. The build warns, and reports
// the end of the error, which says what went wrong. A tag it cannot read, it
// finds out before it packs.
func TestPublishSeedFailureOnlyWarns(t *testing.T) {
	const refused = "unauthorized: authentication required"
	for _, tc := range []struct {
		name   string
		spoil  func(t *testing.T, build string)
		env    []string
		packed bool
		result string
		reason string
	}{
		{name: "tag cannot be read", env: []string{"TEST_TAG_ERROR=" + refused}, result: "Miss",
			reason: `skopeo inspect: Error: parsing image name "docker://` + seedRepo + ":autosd-amd64-traditional-71077049\": reading manifest: " + refused},
		{name: "push refused", env: []string{"TEST_PUSH_ERROR=" + refused}, packed: true, result: "Miss", reason: "skopeo copy: Error: writing blob: " + refused},
		{name: "long error", env: []string{"TEST_PUSH_ERROR=" + strings.Repeat("e", 4000) + ": " + refused}, packed: true, result: "Miss", reason: refused},
		{name: "build root not in the store", spoil: func(t *testing.T, build string) {
			if err := os.RemoveAll(filepath.Join(build, "osbuild_store", "objects", seedObject)); err != nil {
				t.Fatal(err)
			}
		}, packed: true, result: "Miss", reason: "could not pack the build root"},
		{name: "no build pipeline", spoil: func(t *testing.T, build string) {
			writeFiles(t, map[string]string{filepath.Join(build, "image.json"): `{"version":"2","pipelines":[{"name":"rootfs","stages":[]}]}`})
		}, reason: "KeyError: 'build'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry, build := newSeedRegistry(t), builtStore(t, seedObject)
			if tc.spoil != nil {
				tc.spoil(t, build)
			}
			report, log := registry.publish(t, build, t.TempDir(), tc.env...)
			if report.Result != tc.result || report.Publication.Result != "Failed" || report.Publication.Image != "" {
				t.Fatalf("report = %+v, want result %q and a failed publication\n%s", report, tc.result, log)
			}
			message := report.Publication.Message
			if !strings.HasSuffix(message, tc.reason) || len(message) > maxSeedMessage {
				t.Errorf("message = %q (%d bytes), want at most %d that end in %q", message, len(message), maxSeedMessage, tc.reason)
			}
			if !strings.Contains(log, "WARNING: did not publish the build root: ") || !strings.Contains(log, tc.reason) {
				t.Errorf("the build does not warn that %s:\n%s", tc.reason, log)
			}
			if packed := exists(t, filepath.Join(registry.dir, "packed")); packed != tc.packed || registry.read(t, "tag") != "" {
				t.Errorf("packed the build root: %t, want %t; pushed %q, want nothing", packed, tc.packed, registry.read(t, "tag"))
			}
		})
	}
}

// The shell sets up the registry's credentials, and a command that fails there
// would end the build. Without them, as when /tmp is full, a build still
// reports a hit, which takes no registry, and otherwise that publishing failed.
func TestPublishSeedWithoutCredentialsOnlyWarns(t *testing.T) {
	for setup, env := range map[string]string{
		"no file for them":       "BASH_FUNC_mktemp%%=() { echo 'No space left on device' >&2; return 1; }",
		"they cannot be written": "TEST_AUTH_ERROR=No space left on device",
	} {
		for _, tc := range []struct {
			name, mount         string
			result, publication string
		}{
			{name: "hit", mount: makeSeed(t), result: "Hit"},
			{name: "miss", mount: t.TempDir(), result: "Miss", publication: "Failed"},
			{name: "no seed", publication: "Failed"},
		} {
			t.Run(setup+"/"+tc.name, func(t *testing.T) {
				registry := newSeedRegistry(t)
				report, log := registry.publish(t, builtStore(t, seedObject), tc.mount, env)
				if report.Result != tc.result || report.Publication.Result != tc.publication {
					t.Errorf("report = %+v, want result %q and publication %q\n%s", report, tc.result, tc.publication, log)
				}
				if tc.publication != "" && !strings.HasSuffix(report.Publication.Message, "unauthorized: no credentials") {
					t.Errorf("message = %q, want the registry's refusal", report.Publication.Message)
				}
				if !strings.Contains(log, "No space left on device") || !strings.Contains(log, "WARNING: ") {
					t.Errorf("the build does not warn what went wrong:\n%s", log)
				}
				if tag := registry.read(t, "tag"); tag != "" {
					t.Errorf("pushed %q, want nothing", tag)
				}
			})
		}
	}
}

// exists reports whether there is a file at path.
func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// A seed is shared by every build of its tag, so a build root holds only
// packages from the repositories the distro and target define, and files of
// AIB's, which come with the manifest. One that holds any other file, such as a
// package from an OCI or workspace repository, from a repository of the
// build's own or from one that needs credentials, is not published, but the
// build may still use the seed. Neither is one with a file from a source the
// check does not know.
func TestPublishSeedOnlyFromTheDistroAndTarget(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		item       any
		published  bool
	}{
		{name: "distro repository", kind: "org.osbuild.curl", item: distroRepo + "Packages/l/libstdc%2B%2B-14.2.1-1.el10.x86_64.rpm", published: true},
		{name: "target repository", kind: "org.osbuild.curl", item: targetRepo + "pi4-firmware-blob-1-1.noarch.rpm", published: true},
		{name: "distro debug repository", kind: "org.osbuild.curl", item: "https://autosd.example.com/AutoSD/x86_64/debug/Packages/gdb-debuginfo.rpm", published: true},
		{name: "file of AIB's", kind: "org.osbuild.inline", item: map[string]any{"encoding": "base64", "data": ""}, published: true},
		{name: "OCI repository", kind: "org.osbuild.curl", item: "file:///extra-repos/oci-repo/Packages/mine-1-1.x86_64.rpm"},
		{name: "workspace repository", kind: "org.osbuild.curl", item: "http://10.0.0.1:8080/mine-1-1.x86_64.rpm"},
		{name: "own repository on the distro's host", kind: "org.osbuild.curl", item: "https://autosd.example.com/private/mine-1-1.x86_64.rpm"},
		{name: "path leaving the distro repository", kind: "org.osbuild.curl", item: distroRepo + "../../../private/mine-1-1.x86_64.rpm"},
		{name: "encoded path leaving the distro repository", kind: "org.osbuild.curl", item: distroRepo + "%2e%2e/%2e%2e/private/mine-1-1.x86_64.rpm"},
		{name: "plain http to the distro's host", kind: "org.osbuild.curl", item: "http://autosd.example.com/AutoSD/x86_64/os/Packages/mine-1-1.x86_64.rpm"},
		{name: "entitled repository", kind: "org.osbuild.curl", item: map[string]any{"url": distroRepo + "Packages/mine-1-1.x86_64.rpm", "secrets": map[string]any{"name": "org.osbuild.rhsm"}}},
		{name: "distro repository with a token", kind: "org.osbuild.curl", item: distroRepo + "Packages/mine-1-1.x86_64.rpm?token=s3cr3t"},
		{name: "repository that needs no URL", kind: "org.osbuild.librepo", item: map[string]any{"path": "Packages/mine-1-1.x86_64.rpm", "mirror": "rhivos"}},
		{name: "container image", kind: "org.osbuild.skopeo", item: map[string]any{"image": map[string]any{"name": "quay.io/me/app", "digest": "sha256:" + strings.Repeat("d", 64)}}},
		{name: "long URL", kind: "org.osbuild.curl", item: "https://mine.example.com/" + strings.Repeat("p", 4000) + ".rpm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject)
			withFile(t, build, "build", tc.kind, tc.item)
			expectPublication(t, build, tc.published)
		})
	}
}

// expectPublication has a build publish its build root to a tag never pushed,
// or find that it is private, and returns why and the build's log.
func expectPublication(t *testing.T, build string, published bool, env ...string) (message, log string) {
	t.Helper()
	registry := newSeedRegistry(t)
	report, log := registry.publish(t, build, "", env...)
	publication := report.Publication
	if published {
		if publication.Result != "Published" || registry.read(t, "tag") == "" {
			t.Errorf("publication = %+v, want Published\n%s", publication, log)
		}
		return publication.Message, log
	}
	if publication.Result != "Private" || !strings.HasPrefix(publication.Message, "the build root holds ") || len(publication.Message) > maxSeedMessage {
		t.Errorf("publication = %+v, want Private and, in at most %d bytes, the file it holds\n%s", publication, maxSeedMessage, log)
	}
	if exists(t, filepath.Join(registry.dir, "packed")) || registry.read(t, "tag") != "" {
		t.Errorf("a private build root was packed or pushed\n%s", log)
	}
	return publication.Message, log
}

// What a build puts in its image alone never reaches its build root, so a
// build with packages or containers of its own there still publishes: with
// the same build pipeline, its build root is that of any other build.
func TestPublishSeedOfABuildWithItsOwnRepository(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		item       any
	}{
		{name: "package", kind: "org.osbuild.curl", item: "https://mine.example.com/rpms/mine-2-1.x86_64.rpm"},
		{name: "package that needs credentials", kind: "org.osbuild.curl", item: map[string]any{"url": "https://mine.example.com/rpms/mine-2-1.x86_64.rpm?token=s3cr3t", "secrets": map[string]any{"name": "org.osbuild.mtls"}}},
		{name: "container image", kind: "org.osbuild.skopeo", item: map[string]any{"image": map[string]any{"name": "quay.io/me/app", "digest": "sha256:" + strings.Repeat("d", 64)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject)
			withFile(t, build, "rootfs", tc.kind, tc.item)
			expectPublication(t, build, true)
		})
	}
}

// Anyone who may read the build sees why it did not publish, and a repository's
// URL may hold a password or token, so the reason names the source without them.
func TestPrivateSourceHidesCredentials(t *testing.T) {
	const url = "https://ci:s3cr3t@mine.example.com/rpms/mine-1-1.x86_64.rpm?token=s3cr3t"
	for _, tc := range []struct {
		name string
		item any
	}{
		{name: "own repository", item: url},
		{name: "own repository with options", item: map[string]any{"url": url, "insecure": true}},
		{name: "entitled repository", item: map[string]any{"url": url, "secrets": map[string]any{"name": "org.osbuild.mtls"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject)
			withFile(t, build, "build", "org.osbuild.curl", tc.item)
			message, log := expectPublication(t, build, false)
			if !strings.HasPrefix(message, "the build root holds https://mine.example.com/rpms/mine-1-1.x86_64.rpm, ") {
				t.Errorf("message = %q, want the package it holds", message)
			}
			if strings.Contains(message+log, "s3cr3t") {
				t.Errorf("the build shows the repository's credentials: %q\n%s", message, log)
			}
		})
	}
}

// The reason names what is wrong with the file: a package from the distro's own
// repository that needs credentials is not said to come from elsewhere.
func TestPrivateReasonSaysWhatIsWrong(t *testing.T) {
	const pkg = "Packages/mine-1-1.x86_64.rpm"
	digest := "sha256:" + strings.Repeat("d", 64)
	for _, tc := range []struct {
		name, kind string
		item       any
		reason     string
	}{
		{name: "own repository", kind: "org.osbuild.curl", item: "https://mine.example.com/" + pkg,
			reason: "https://mine.example.com/" + pkg + ", from outside the repositories of the distro and target and the mirrors the OperatorConfig shares"},
		{name: "entitled distro repository", kind: "org.osbuild.curl", item: map[string]any{"url": distroRepo + pkg, "secrets": map[string]any{"name": "org.osbuild.rhsm"}},
			reason: distroRepo + pkg + ", which needs credentials"},
		{name: "distro repository with a token", kind: "org.osbuild.curl", item: distroRepo + pkg + "?token=s3cr3t",
			reason: distroRepo + pkg + ", which needs credentials"},
		{name: "container image", kind: "org.osbuild.skopeo", item: map[string]any{"image": map[string]any{"name": "quay.io/me/app", "digest": digest}},
			reason: ", which is neither a package nor a file of AIB's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject)
			withFile(t, build, "build", tc.kind, tc.item)
			message, _ := expectPublication(t, build, false)
			if reason := strings.TrimPrefix(message, "the build root holds "); !strings.HasSuffix(reason, tc.reason) {
				t.Errorf("reason = %q, want it to end in %q", reason, tc.reason)
			}
		})
	}
}

// A cluster may get the distro's packages through a mirror, which AIB does
// not name. A build cannot tell a mirror from a repository of its own, so
// only the repositories the OperatorConfig shares count as the distro's: a URL
// covers that path and below, a bare host the whole host. Where AIB cannot
// name the distro's repositories at all, as without a subscription to them,
// the build warns and the shared repositories alone count.
func TestPublishSeedFromTheSharedRepositories(t *testing.T) {
	const mirrored = "https://mirror.example.com/autosd/AutoSD/x86_64/os/Packages/mine-1-1.x86_64.rpm"
	for _, tc := range []struct {
		name, shared, item string
		aibFails           bool
		published          bool
	}{
		{name: "a mirror the OperatorConfig shares", shared: "https://mirror.example.com/autosd/", item: mirrored, published: true},
		{name: "a mirror shared by its host", shared: "https://mirror.example.com", item: mirrored, published: true},
		{name: "one of several shared repositories", shared: "https://other.example.com/x/ https://mirror.example.com/autosd/", item: mirrored, published: true},
		{name: "a mirror no one shares", item: mirrored},
		{name: "outside the shared path", shared: "https://mirror.example.com/autosd/", item: "https://mirror.example.com/private/mine-1-1.x86_64.rpm"},
		{name: "a shared mirror with a token", shared: "https://mirror.example.com/autosd/", item: mirrored + "?token=s3cr3t"},
		{name: "leaving the shared path", shared: "https://mirror.example.com/autosd/", item: "https://mirror.example.com/autosd/../private/mine-1-1.x86_64.rpm"},
		{name: "AIB names no repositories, all shared", shared: "https://autosd.example.com/ https://mirror.example.com/", item: mirrored, aibFails: true, published: true},
		{name: "AIB names no repositories, none shared", item: distroRepo + "Packages/mine-1-1.x86_64.rpm", aibFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject)
			withFile(t, build, "build", "org.osbuild.curl", tc.item)
			env := []string{"SEED_REPOSITORIES=" + tc.shared}
			if tc.aibFails {
				env = append(env, "TEST_AIB_FAILS=1")
			}
			_, log := expectPublication(t, build, tc.published, env...)
			if warned := strings.Contains(log, "WARNING: AIB could not name the repositories"); warned != tc.aibFails {
				t.Errorf("warned that AIB named no repositories: %t, want %t\n%s", warned, tc.aibFails, log)
			}
		})
	}
}

// The repositories a seed may hold packages from are those AIB composes for
// the build's distro, target and architecture alone: none of the build's
// manifest, defines or extra arguments, which may point the distro's own
// repositories elsewhere, reach the reference compose.
func TestSeedReferenceHasNoInputsOfTheBuild(t *testing.T) {
	registry, build := newSeedRegistry(t), builtStore(t, seedObject)
	_, log := registry.publish(t, build, "")
	args := strings.Split(strings.TrimSpace(registry.read(t, "aib.args")), "\n")
	want := []string{"list-rpms", "--distro", "autosd", "--target", "rpi4", "--arch", "x86_64", "--cache", build + "/dnf-cache", "--dump-variables"}
	if len(args) != len(want)+1 || !slices.Equal(args[:len(want)], want) {
		t.Errorf("reference compose = %q, want %q and its manifest\n%s", args, want, log)
	}
	if manifest := registry.read(t, "aib.manifest"); manifest != "name: seed-reference\n" {
		t.Errorf("reference manifest = %q, want only a name", manifest)
	}
}
