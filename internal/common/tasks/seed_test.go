package tasks

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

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
	for _, name := range []string{"seed-ref", "seed-publish-ref", "seed-repositories"} {
		if !slices.ContainsFunc(task.Spec.Params, func(p tektonv1.ParamSpec) bool {
			return p.Name == name && p.Default != nil && p.Default.StringVal == ""
		}) {
			t.Errorf("task does not declare %s with an empty default", name)
		}
	}
	pipeline := GenerateTektonPipeline("automotive-build-pipeline", "test-ns", &BuildConfig{})
	for _, name := range []string{"seed-ref", "seed-publish-ref", "seed-repositories"} {
		if !slices.ContainsFunc(pipeline.Spec.Params, func(p tektonv1.ParamSpec) bool { return p.Name == name }) {
			t.Errorf("pipeline does not declare %s", name)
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
	builder    = "automotive-image-builder-1.3.8-1.el10.noarch osbuild-193-1.el10.x86_64"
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

// fakeTools puts rpm, pigz, osbuild, aib-dev and skopeo stand-ins on PATH.
// rpm -q reports the builder packages. osbuild --inspect prints the manifest,
// which the tests write with the IDs osbuild would add.
func fakeTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, map[string]string{
		filepath.Join(dir, "rpm"):     "#!/bin/bash\n[ \"$1\" = -q ] && printf 'osbuild-193-1.el10.x86_64\\nautomotive-image-builder-1.3.8-1.el10.noarch\\n'\n",
		filepath.Join(dir, "pigz"):    "#!/bin/bash\nexec gzip \"$@\"\n",
		filepath.Join(dir, "osbuild"): "#!/bin/bash\n[ \"$1\" = --inspect ] && exec cat \"$2\"\nexit 1\n",
		// aib-dev records its arguments and manifest, logs to stderr and
		// prints the variables of the distro and target, then the RPMs.
		// With $TEST_AIB_FAILS it fails, as without a subscription to the
		// distro's repositories.
		filepath.Join(dir, "aib-dev"): `#!/bin/bash
printf '%s\n' "$@" > "$0.args"
cat "${@: -1}" > "$0.manifest"
echo "INFO composing" >&2
[ -z "$TEST_AIB_FAILS" ] || { echo "ERROR: no subscription" >&2; exit 1; }
cat "$0.variables"
echo kernel-6.12.0-1.el10.x86_64
`,
		filepath.Join(dir, "aib-dev.variables"): stockVariables(),
		// skopeo inspects the image $TEST_TAG describes, if any: a tag never
		// pushed names none, which skopeo reports as the registry does, unless
		// $TEST_TAG_ERROR gives another failure.
		filepath.Join(dir, "skopeo"): `#!/bin/bash
[ "$1" = inspect ] && [ -s "$TEST_TAG" ] && exec cat "$TEST_TAG"
echo "time=\"2026-12-13T12:00:00Z\" level=fatal msg=\"Error parsing image name \\\"${@: -1}\\\": ${TEST_TAG_ERROR:-reading manifest: manifest unknown}\"" >&2
exit 1
`,
	})
	for _, tool := range []string{"rpm", "pigz", "osbuild", "aib-dev", "skopeo"} {
		if err := os.Chmod(filepath.Join(dir, tool), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// makeSeed lays out a seed as the image volume shows it: a published store
// with seed.json at its root.
func makeSeed(t *testing.T, seedBuilder string) string {
	t.Helper()
	seed := t.TempDir()
	meta, _ := json.Marshal(map[string]any{
		"builder": seedBuilder, "published": "2026-12-04T03:10:00Z",
	})
	writeFiles(t, map[string]string{
		filepath.Join(seed, "seed.json"):                                                 string(meta),
		filepath.Join(seed, "objects", seedObject, "object.info"):                        "{}",
		filepath.Join(seed, "objects", seedObject, "object.lock"):                        "",
		filepath.Join(seed, "objects", seedObject, "data", "tree", "usr", "bin", "sudo"): "sudo",
		filepath.Join(seed, "objects", seedRPMs, "object.info"):                          "{}",
		filepath.Join(seed, "objects", seedRPMs, "data", "tree", "etc", "os-release"):    "ID=autosd",
		filepath.Join(seed, "sources", "org.osbuild.files", "sha256:aa"):                 "RPM:sudo\tsudo-1.9.15-1.el10.x86_64",
	})
	return seed
}

func runSeedScript(t *testing.T, body string, env ...string) string {
	t.Helper()
	functions := "fail() { echo \"ERROR: $*\" >&2; exit 1; }\n" + shellFunctions(t, buildImageScript, "seed_builder() {", "\nprepare_build_directory\n")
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
// the build's store and links its tree from the seed; the RPMs are copied,
// because the files input hard-links them into the build.
func TestLinkSeedLinksEverySeededObject(t *testing.T) {
	seed, build := makeSeed(t, builder), t.TempDir()
	out := runSeedScript(t, `link_seed && printf '%s|%s' "$SEED_RESULT" "$SEED_MESSAGE" > "$BUILD_DIR/result"`,
		"SEED_REF=registry/builds/aib-seed@sha256:"+strings.Repeat("b", 64), "SEED_PATH="+seed, "BUILD_DIR="+build, "PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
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
	source, err := os.Lstat(filepath.Join(store, "sources", "org.osbuild.files", "sha256:aa"))
	if err != nil || !source.Mode().IsRegular() {
		t.Errorf("seeded RPM is not a copy in the build's store: %v %v", source, err)
	}
	result, _ := os.ReadFile(filepath.Join(build, "result"))
	if string(result) != "Offered|" {
		t.Fatalf("result = %q, want Offered with no message\n%s", result, out)
	}
}

// A seed's trees are only as good as the osbuild and AIB that built them, so
// a build running others ignores them and says why. Its sources are named by
// their checksum and serve any builder.
func TestLinkSeedRejectsAnotherBuilder(t *testing.T) {
	seed, build := makeSeed(t, "automotive-image-builder-1.3.7-1.el10.noarch osbuild-192-1.el10.x86_64"), t.TempDir()
	out := runSeedScript(t, `link_seed && printf '%s|%s' "$SEED_RESULT" "$SEED_MESSAGE" > "$BUILD_DIR/result"`,
		"SEED_REF=registry/builds/aib-seed@sha256:"+strings.Repeat("b", 64), "SEED_PATH="+seed, "BUILD_DIR="+build, "PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
	if entries, _ := os.ReadDir(filepath.Join(build, "osbuild_store", "objects")); len(entries) != 0 {
		t.Errorf("objects of a rejected seed were linked: %v", entries)
	}
	if source, err := os.Lstat(filepath.Join(build, "osbuild_store", "sources", "org.osbuild.files", "sha256:aa")); err != nil || !source.Mode().IsRegular() {
		t.Errorf("the sources of a rejected seed, named by checksum, were not copied: %v %v", source, err)
	}
	result, _ := os.ReadFile(filepath.Join(build, "result"))
	if !strings.HasPrefix(string(result), "Rejected|") || !strings.Contains(string(result), "osbuild-192-1.el10.x86_64") || !strings.Contains(string(result), "osbuild-193-1.el10.x86_64") {
		t.Fatalf("result = %q, want Rejected naming both builders", result)
	}
	if !strings.Contains(out, "WARNING") {
		t.Errorf("a rejected seed is not reported in the log:\n%s", out)
	}
}

// AIB has osbuild save the trees a later build in the same directory could
// start from. A build that may publish its build root is the only one in its
// directory, so osbuild saves that tree alone: each other one is a copy of up
// to several gigabytes that no build reads. Other builds run osbuild as AIB
// asks.
func TestPublishingBuildSavesOnlyItsBuildRoot(t *testing.T) {
	asked := []string{"build", "extra-tree-content", "qm_rootfs_base", "qm_rootfs", "data", "rootfs", builtTree}
	args := []string{"--store", "/build/osbuild_store", "--output-directory", "/build/image output"}
	for _, tree := range asked {
		args = append(args, "--checkpoint", tree)
	}
	args = append(args, "--cache-max-size=unlimited", "--export", "image", "/build/image.json")
	script := "set -e -o pipefail\n" + shellFunctions(t, buildImageScript, "seed_builder() {", "\nprepare_build_directory\n") +
		shellFunctions(t, buildImageScript, "declare -a COMMON_BUILD_ARGS=(", "\nrun_aib_command() {") + "\n" +
		`printf '%s\n' "${COMMON_BUILD_ARGS[@]}" > "$TEST_DIR/aib"
osbuild "$@"`
	for _, tc := range []struct {
		name, publishRef string
		saved            []string
		unlimited        bool
	}{
		{name: "may publish", publishRef: "registry/builds/aib-seed:autosd-amd64-traditional-71077049", saved: []string{"build"}, unlimited: true},
		{name: "may not publish", saved: asked},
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
				"BUILD_DIR="+dir, "SEED_PUBLISH_REF="+tc.publishRef)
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

// buildManifest writes the osbuild manifest of a build whose build pipeline
// ends in the stage buildRoot, as osbuild --inspect shows it, with an
// earlier stage of its own and a pipeline that builds on it.
func buildManifest(t *testing.T, build, buildRoot string) {
	t.Helper()
	manifest, _ := json.Marshal(map[string]any{
		"version": "2",
		"pipelines": []any{
			map[string]any{"name": "build", "stages": []any{
				map[string]any{"type": "org.osbuild.rpm", "id": strings.Repeat("0", 64)}, map[string]any{"type": "org.osbuild.mkdir", "id": buildRoot},
			}},
			map[string]any{"name": "rootfs", "build": "name:build", "stages": []any{map[string]any{"type": "org.osbuild.rpm", "id": builtTree}}},
		},
	})
	writeFiles(t, map[string]string{filepath.Join(build, "image.json"): string(manifest)})
}

// A seed hits when it holds the build's build root: the tree of the
// manifest's build pipeline, which osbuild names by the pipeline's last stage
// and loads from the store instead of building. A rejected seed's trees were
// never linked, so it stays rejected. A build without a seed reports nothing
// but still finds its build root.
func TestSeedOutcome(t *testing.T) {
	seedRef := "SEED_REF=registry/builds/aib-seed@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, buildRoot, result, seedRef string
		want                             any
	}{
		{name: "hit", buildRoot: seedObject, result: "Offered", seedRef: seedRef, want: map[string]any{"result": "Hit"}},
		{name: "miss", buildRoot: strings.Repeat("c", 64), result: "Offered", seedRef: seedRef,
			want: map[string]any{"result": "Miss", "message": "the seed holds no build root for this build's manifest"}},
		{name: "rejected", buildRoot: seedObject, result: "Rejected", seedRef: seedRef,
			want: map[string]any{"result": "Rejected", "message": "seed was built by X"}},
		{name: "no seed", buildRoot: seedObject, seedRef: "SEED_REF=", want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed, build := makeSeed(t, builder), t.TempDir()
			buildManifest(t, build, tc.buildRoot)
			out := runSeedScript(t, `SEED_RESULT="$TEST_RESULT"; [ "$SEED_RESULT" != Rejected ] || SEED_MESSAGE="seed was built by X"
seed_outcome
seed_report > "$BUILD_DIR/outcome"
printf '%s' "$SEED_BUILD_ROOT" > "$BUILD_DIR/build-root"`,
				tc.seedRef, "SEED_PATH="+seed, "BUILD_DIR="+build, "TEST_RESULT="+tc.result, "PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
			raw, _ := os.ReadFile(filepath.Join(build, "outcome"))
			var got any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("outcome is not JSON: %v: %q\n%s", err, raw, out)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("outcome = %v, want %v", got, tc.want)
			}
			if root, _ := os.ReadFile(filepath.Join(build, "build-root")); string(root) != tc.buildRoot {
				t.Errorf("build root = %q, want the build pipeline's last stage %s", root, tc.buildRoot)
			}
		})
	}
}

// A manifest without a single build pipeline has no build root to look for.
func TestSeedOutcomeNeedsABuildPipeline(t *testing.T) {
	build := t.TempDir()
	writeFiles(t, map[string]string{filepath.Join(build, "image.json"): `{"version":"2","pipelines":[{"name":"rootfs","stages":[{"type":"org.osbuild.rpm","id":"` + builtTree + `"}]}]}`})
	out := runSeedScript(t, `SEED_RESULT=Offered; if seed_outcome; then echo found; else echo "none: $SEED_RESULT"; fi`,
		"BUILD_DIR="+build, "PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
	if !strings.HasSuffix(strings.TrimSpace(out), "none: Offered") {
		t.Fatalf("seed_outcome on a manifest without a build pipeline:\n%s", out)
	}
}

// distroRepo is the repository the distro defines for the test builds.
const distroRepo = "https://autosd.example.com/AutoSD/x86_64/os/"

// laterTrees are the pipelines a build's manifest runs after its build
// pipeline, the key pipelines among them, by the ID of the tree each makes.
var laterTrees = func() map[string]string {
	trees := map[string]string{}
	for _, name := range []string{"build-keys", "kernel-keys", "rootfs", "data", "extra-tree-content"} {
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

// withSource adds an item to a source of a build's osbuild manifest.
func withSource(t *testing.T, build, kind, checksum string, item any) {
	t.Helper()
	path := filepath.Join(build, "image.json")
	var manifest map[string]any
	if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatalf("image.json: %v", err)
	}
	sources := manifest["sources"].(map[string]any)
	if _, ok := sources[kind]; !ok {
		sources[kind] = map[string]any{"items": map[string]any{}}
	}
	sources[kind].(map[string]any)["items"].(map[string]any)[checksum] = item
	raw, _ := json.Marshal(manifest)
	writeFiles(t, map[string]string{path: string(raw)})
}

// builtStore is a build directory after osbuild ran: the manifest, as osbuild
// --inspect shows it, and the store. The store holds the build root, the
// tree of the build pipeline, named by the pipeline's last stage, the trees
// of the pipelines after it, the key pipelines' among them, a tree and a
// source an earlier seed brought, and the sources the manifest names, each
// "RPM:NAME<tab>NEVRA" from the distro's repository or, for an inline
// source, text.
func builtStore(t *testing.T, buildRoot string, sources map[string]string) string {
	t.Helper()
	build := t.TempDir()
	store := filepath.Join(build, "osbuild_store")
	curl, inline := map[string]any{}, map[string]any{}
	files := map[string]string{
		filepath.Join(store, "objects", buildRoot, "object.info"):                        "{}",
		filepath.Join(store, "objects", buildRoot, "data", "tree", "usr", "bin", "sudo"): "sudo built for " + t.Name(),
		filepath.Join(store, "objects", staleTree, "object.info"):                        "{}",
		filepath.Join(store, "objects", staleTree, "data", "tree", "etc", "os-release"):  "ID=old",
		filepath.Join(store, "sources", "org.osbuild.files", "sha256:dead"):              "RPM:old\told-1-1.el10.noarch",
	}
	pipelines := []any{map[string]any{"name": "build", "stages": []any{
		map[string]any{"type": "org.osbuild.rpm", "id": strings.Repeat("0", 64)}, map[string]any{"type": "org.osbuild.mkdir", "id": buildRoot},
	}}}
	for _, name := range slices.Sorted(maps.Keys(laterTrees)) {
		id := laterTrees[name]
		pipelines = append(pipelines, map[string]any{"name": name, "build": "name:build", "stages": []any{map[string]any{"type": "org.osbuild.copy", "id": id}}})
		files[filepath.Join(store, "objects", id, "object.info")] = "{}"
		files[filepath.Join(store, "objects", id, "data", "tree", name)] = "made by " + name
	}
	for checksum, content := range sources {
		files[filepath.Join(store, "sources", "org.osbuild.files", checksum)] = content
		if strings.HasPrefix(content, "RPM:") {
			curl[checksum] = distroRepo + "Packages/" + strings.TrimPrefix(checksum, "sha256:") + ".rpm"
		} else {
			inline[checksum] = map[string]any{"encoding": "base64", "data": ""}
		}
	}
	manifest, _ := json.Marshal(map[string]any{
		"version":   "2",
		"pipelines": pipelines,
		"sources":   map[string]any{"org.osbuild.curl": map[string]any{"items": curl}, "org.osbuild.inline": map[string]any{"items": inline}},
	})
	files[filepath.Join(build, "image.json")] = string(manifest)
	writeFiles(t, files)
	if err := os.Chmod(filepath.Join(store, "objects", buildRoot, "data", "tree", "usr", "bin", "sudo"), 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	return build
}

// seedRegistry keeps the blobs of every seed pushed to it, as the internal
// registry keeps an ImageStream's layers, so a pushed layout may leave out
// the layers it already holds.
type seedRegistry struct{ blobs string }

func newSeedRegistry(t *testing.T) seedRegistry {
	return seedRegistry{blobs: t.TempDir()}
}

type ociManifest struct {
	Config struct{ Digest string }
	Layers []struct {
		Digest, MediaType string
		Size              int64
	}
}

func readBlob(t *testing.T, dir, digest string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(digest, "sha256:")))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); "sha256:"+hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("blob %s does not match its digest", digest)
	}
	return data
}

// push stores a layout's blobs and returns its manifest digest and the
// layers it brought, failing when the manifest names a layer neither the
// layout nor the registry holds.
func (r seedRegistry) push(t *testing.T, layout string) (string, ociManifest, []string) {
	t.Helper()
	var index struct{ Manifests []struct{ Digest string } }
	if raw, err := os.ReadFile(filepath.Join(layout, "index.json")); err != nil || json.Unmarshal(raw, &index) != nil || len(index.Manifests) != 1 {
		t.Fatalf("index.json: %v %+v", err, index)
	}
	entries, err := os.ReadDir(filepath.Join(layout, "blobs", "sha256"))
	if err != nil {
		t.Fatal(err)
	}
	var brought []string
	for _, entry := range entries {
		digest := "sha256:" + entry.Name()
		data := readBlob(t, filepath.Join(layout, "blobs", "sha256"), digest)
		if err := os.WriteFile(filepath.Join(r.blobs, entry.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
		brought = append(brought, digest)
	}
	var manifest ociManifest
	if err := json.Unmarshal(readBlob(t, r.blobs, index.Manifests[0].Digest), &manifest); err != nil {
		t.Fatal(err)
	}
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(readBlob(t, r.blobs, manifest.Config.Digest), &config); err != nil || len(config.RootFS.DiffIDs) != len(manifest.Layers) {
		t.Fatalf("config: %v %+v for %d layers", err, config, len(manifest.Layers))
	}
	for i, layer := range manifest.Layers {
		if layer.MediaType != "application/vnd.oci.image.layer.v1.tar+gzip" {
			t.Errorf("layer %d media type = %q", i, layer.MediaType)
		}
		data := readBlob(t, r.blobs, layer.Digest)
		if int64(len(data)) != layer.Size {
			t.Errorf("layer %d size = %d, want %d", i, layer.Size, len(data))
		}
		gz, err := gzip.NewReader(strings.NewReader(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, gz); err != nil {
			t.Fatal(err)
		}
		if diffID := "sha256:" + hex.EncodeToString(hash.Sum(nil)); diffID != config.RootFS.DiffIDs[i] {
			t.Errorf("layer %d diff_id = %s, want the uncompressed layer's %s", i, config.RootFS.DiffIDs[i], diffID)
		}
	}
	return index.Manifests[0].Digest, manifest, brought
}

// entries lists a layer's paths with their modes.
func (r seedRegistry) entries(t *testing.T, digest string) map[string]int64 {
	t.Helper()
	gz, err := gzip.NewReader(strings.NewReader(string(readBlob(t, r.blobs, digest))))
	if err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(gz)
	modes := map[string]int64{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return modes
		}
		if err != nil {
			t.Fatal(err)
		}
		modes[strings.TrimSuffix(header.Name, "/")] = header.Mode
	}
}

// mount lays out an image's layers in order, as an image volume shows them.
func (r seedRegistry) mount(t *testing.T, manifest ociManifest) string {
	t.Helper()
	dir := t.TempDir()
	for _, layer := range manifest.Layers {
		gz, err := gzip.NewReader(strings.NewReader(string(readBlob(t, r.blobs, layer.Digest))))
		if err != nil {
			t.Fatal(err)
		}
		reader := tar.NewReader(gz)
		for {
			header, err := reader.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, header.Name)
			switch header.Typeflag {
			case tar.TypeDir:
				err = os.MkdirAll(target, 0o755)
			case tar.TypeReg:
				var data []byte
				if data, err = io.ReadAll(reader); err == nil {
					err = os.WriteFile(target, data, 0o644)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

type seedPublication struct {
	// result is what the build reports it did with its build root, "" for
	// no report.
	result string
	// ref is the seed the build reports as published.
	ref string
	// message is why the build reports it did not publish.
	message string
	// layout is what the build pushed, or "" when it pushed nothing.
	layout string
	// log is what the seed steps printed.
	log string
}

// offeredSeed is the seed a build was offered: its digest reference, its
// mount and what linking it found, Offered or Rejected.
type offeredSeed struct{ ref, path, result string }

// publishSeed runs a build's seed steps after osbuild ran: it finds the
// build root and whether the offered seed held it, and publishes.
func publishSeed(t *testing.T, build string, offered offeredSeed, seedBuilder, published string, env ...string) seedPublication {
	t.Helper()
	pushed := filepath.Join(t.TempDir(), "pushed")
	// Unless a test says otherwise, the tag still names the seed the build
	// was offered.
	tag := ""
	if offered.ref != "" {
		tag = tagNaming(t, strings.TrimPrefix(offered.ref, seedRepo))
	}
	env = append([]string{"SEED_PUBLISH_REF=registry/builds/aib-seed:autosd-amd64-traditional-71077049", "SEED_REF=" + offered.ref, "SEED_PATH=" + offered.path, "TEST_TAG=" + tag,
		"BUILD_DIR=" + build, "TEST_PUSHED=" + pushed, "TEST_BUILDER=" + seedBuilder, "TEST_RESULT=" + offered.result, "TEST_PUBLISHED=" + published,
		"AIB_IMAGE_PINNED=registry/aib@sha256:" + strings.Repeat("a", 64), "DISTRO=autosd", "TARGET=rpi4", "ARCH=x86_64",
		"PATH=" + fakeTools(t) + ":" + os.Getenv("PATH")}, env...)
	out := runSeedScript(t, `log_elapsed() { :; }
seed_builder() { echo "$TEST_BUILDER"; }
create_service_account_auth() { : > "$2"; }
date() { echo "$TEST_PUBLISHED"; }
copy_to_registry() { cp -a "${1#oci:}" "$TEST_PUSHED" && jq -r '.manifests[0].digest' "$TEST_PUSHED/index.json" > "$3"; }
SEED_RESULT=$TEST_RESULT
seed_outcome
publish_seed
printf '%s' "${SEED_PUBLICATION:-null}" > "$TEST_PUSHED.json"`, env...)
	raw, err := os.ReadFile(pushed + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Result, Image, Message string }
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("seed publication %q: %v\n%s", raw, err, out)
	}
	if _, err := os.Stat(filepath.Join(build, "seed-publish")); !os.IsNotExist(err) {
		t.Errorf("the packed seed was left in the build directory: %v", err)
	}
	publication := seedPublication{result: report.Result, ref: report.Image, message: report.Message, log: out}
	if _, err := os.Stat(pushed); err == nil {
		publication.layout = pushed
	}
	return publication
}

// tagNaming is what skopeo inspect prints for a tag that names the image
// with digest.
func tagNaming(t *testing.T, digest string) string {
	t.Helper()
	tag := filepath.Join(t.TempDir(), "tag.json")
	writeFiles(t, map[string]string{tag: `{"Digest":"` + digest + `","Labels":null}`})
	return tag
}

type seedDescription struct {
	Builder   string `json:"builder"`
	AIBImage  string `json:"aib_image"`
	Published string `json:"published"`
	Layers    []struct {
		Digest    string           `json:"digest"`
		Object    string           `json:"object"`
		Published string           `json:"published"`
		Sources   map[string]int64 `json:"sources"`
	} `json:"layers"`
}

func describedSeed(t *testing.T, mount string) seedDescription {
	t.Helper()
	var description seedDescription
	if raw, err := os.ReadFile(filepath.Join(mount, "seed.json")); err != nil || json.Unmarshal(raw, &description) != nil {
		t.Fatalf("seed.json: %v %s", err, raw)
	}
	return description
}

// buildRoots lists the build roots a seed holds, in its layers' order.
func (d seedDescription) buildRoots() []string {
	var roots []string
	for _, layer := range d.Layers {
		if layer.Object != "" {
			roots = append(roots, layer.Object)
		}
	}
	return roots
}

func layerDigests(manifest ociManifest) []string {
	var digests []string
	for _, layer := range manifest.Layers {
		digests = append(digests, layer.Digest)
	}
	return digests
}

const (
	sudoRPM    = "RPM:sudo\tsudo-1.9.15-1.el10.x86_64"
	newSudoRPM = "RPM:sudo\tsudo-1.9.17-1.el10.x86_64"
	tmuxRPM    = "RPM:tmux\ttmux-3.4-1.el10.x86_64"
	inlineUnit = "[Unit]\nDescription=an inline source\n"
	seedRepo   = "registry/builds/aib-seed@"
)

// The kernel package dwarfs the others, as it does in a real seed.
var kernelRPM = "RPM:kernel\tkernel-6.12.0-1.el10.x86_64\n" + strings.Repeat("k", 64<<10)

// A seed is an OCI image whose layers lay out an osbuild store: the build
// root, the tree of osbuild's build pipeline, as a layer of its own, the
// sources the build downloaded in a layer of whole files, and seed.json last.
// No other tree is ever published, the key pipelines' least of all, nor
// sources the build did not use, nor inline sources, which come with the
// manifest. Owners are numeric and setuid bits survive.
func TestPublishSeedHoldsOnlyTheBuildRoot(t *testing.T) {
	registry := newSeedRegistry(t)
	build := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM, "sha256:ee": inlineUnit})
	publication := publishSeed(t, build, offeredSeed{}, builder, "2026-12-10T03:00:00Z")
	if publication.layout == "" {
		t.Fatal("a first seed was not pushed")
	}
	digest, manifest, _ := registry.push(t, publication.layout)
	if publication.result != "Published" || publication.ref != seedRepo+digest || publication.message != "" {
		t.Errorf("publication = %+v, want Published with the pushed digest %s", publication, digest)
	}
	if len(manifest.Layers) != 3 {
		t.Fatalf("layers = %d, want the build root, the sources and seed.json", len(manifest.Layers))
	}
	for _, layer := range manifest.Layers {
		for name := range registry.entries(t, layer.Digest) {
			for pipeline, id := range laterTrees {
				if strings.Contains(name, id) {
					t.Errorf("the %s tree is in the seed: %s", pipeline, name)
				}
			}
			if name != "objects" && !strings.HasPrefix(name, "objects/"+seedObject) && !strings.HasPrefix(name, "sources") && name != "seed.json" {
				t.Errorf("layer %s holds %s, which is not the build root", layer.Digest[:15], name)
			}
		}
	}
	object, sources := registry.entries(t, manifest.Layers[0].Digest), registry.entries(t, manifest.Layers[1].Digest)
	if mode, ok := object["objects/"+seedObject+"/data/tree/usr/bin/sudo"]; !ok || mode&0o7777 != 0o4755 {
		t.Errorf("build root layer: sudo mode %o (present %t), want 4755: %v", mode, ok, object)
	}
	if _, ok := object["objects/"+seedObject+"/object.info"]; !ok {
		t.Errorf("build root layer lacks object.info: %v", object)
	}
	wantSources := []string{"sources", "sources/org.osbuild.files", "sources/org.osbuild.files/sha256:aa", "sources/org.osbuild.files/sha256:kk"}
	if got := slices.Sorted(maps.Keys(sources)); !slices.Equal(got, wantSources) {
		t.Errorf("sources layer = %v, want %v", got, wantSources)
	}
	if got := slices.Collect(maps.Keys(registry.entries(t, manifest.Layers[2].Digest))); !slices.Equal(got, []string{"seed.json"}) {
		t.Errorf("last layer = %v, want seed.json", got)
	}

	description := describedSeed(t, registry.mount(t, manifest))
	if description.Builder != builder || description.AIBImage != "registry/aib@sha256:"+strings.Repeat("a", 64) || description.Published != "2026-12-10T03:00:00Z" {
		t.Errorf("seed.json = %+v", description)
	}
	if len(description.Layers) != 2 || description.Layers[0].Object != seedObject || description.Layers[0].Published != "2026-12-10T03:00:00Z" ||
		description.Layers[0].Digest != manifest.Layers[0].Digest || description.Layers[1].Digest != manifest.Layers[1].Digest || len(description.Layers[1].Sources) != 2 {
		t.Errorf("seed.json layers = %+v, want the build root and the sources layer by digest", description.Layers)
	}
}

// Each build that misses adds its build root to those of the seed it started
// from, so one tag holds the build roots of builds with other packages, such
// as QM's or another target's. The seed keeps the four most recently
// published. A layer it keeps is named by digest and not pushed again, so the
// registry and the nodes that pulled it keep it, and kept layers come first,
// in their order, so a node reuses the layers it unpacked.
func TestPublishSeedAddsItsBuildRoot(t *testing.T) {
	registry := newSeedRegistry(t)
	sources := map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM, "sha256:ee": inlineUnit}
	var offered offeredSeed
	var previous []string
	layerOf := map[string]string{}
	var roots []string
	for i := range 6 {
		root := strings.Repeat(strconv.Itoa(i+1), 64)
		roots = append(roots, root)
		publication := publishSeed(t, builtStore(t, root, sources), offered, builder, fmt.Sprintf("2026-12-1%dT03:00:00Z", i))
		if publication.layout == "" {
			t.Fatalf("build %d missed the seed but published nothing", i+1)
		}
		digest, manifest, brought := registry.push(t, publication.layout)
		description := describedSeed(t, registry.mount(t, manifest))
		want := roots[max(0, len(roots)-4):]
		if got := description.buildRoots(); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
			t.Fatalf("build %d: seed holds build roots %v, want the four most recently published %v", i+1, got, want)
		}
		layers := layerDigests(manifest)
		var kept []string
		for _, layer := range previous {
			if slices.Contains(layers, layer) {
				kept = append(kept, layer)
			}
		}
		if !slices.Equal(layers[:len(kept)], kept) {
			t.Errorf("build %d: layers = %v, want the kept ones first, in the previous seed's order: %v", i+1, layers, kept)
		}
		for _, layer := range description.Layers {
			if kept := slices.Contains(previous, layer.Digest); kept == slices.Contains(brought, layer.Digest) {
				t.Errorf("build %d: layer %s kept from the previous seed: %t, pushed: %t", i+1, layer.Digest[:15], kept, !kept)
			}
			if layer.Object == root {
				layerOf[root] = layer.Digest
			} else if layer.Object != "" && layer.Digest != layerOf[layer.Object] {
				t.Errorf("build %d: build root %s changed layers", i+1, layer.Object[:8])
			}
		}
		offered = offeredSeed{ref: seedRepo + digest, path: registry.mount(t, manifest), result: "Offered"}
		previous = layers[:len(layers)-1]
	}
}

// A build root a seed holds was published by a build with the same
// packages, so a build that finds its own in the seed publishes nothing.
// A seed another builder made holds build roots this build cannot use, so
// it drops them but keeps the sources, named by checksum. A sources layer is
// kept while at least half its bytes are sources of the build.
func TestPublishSeedFromTheOfferedSeed(t *testing.T) {
	registry := newSeedRegistry(t)
	first := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM, "sha256:ee": inlineUnit})
	firstDigest, firstManifest, _ := registry.push(t, publishSeed(t, first, offeredSeed{}, builder, "2026-12-10T03:00:00Z").layout)
	mount := registry.mount(t, firstManifest)
	buildRootLayer, sourcesLayer := firstManifest.Layers[0].Digest, firstManifest.Layers[1].Digest
	otherBuilder := "automotive-image-builder-1.4.0-1.el10.noarch osbuild-194-1.el10.x86_64"
	otherRoot := strings.Repeat("c", 64)

	for _, tc := range []struct {
		name, buildRoot, builder, result string
		sources                          map[string]string
		// kept are the first seed's layers the new one names; packed the
		// sources the new layer holds.
		kept          []string
		packedSources []string
		wantRoots     []string
		wantNothing   bool
	}{
		{name: "build root held", buildRoot: seedObject, builder: builder, result: "Offered",
			sources: map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM}, wantNothing: true},
		{name: "a package moved on", buildRoot: otherRoot, builder: builder, result: "Offered",
			sources: map[string]string{"sha256:a2": newSudoRPM, "sha256:kk": kernelRPM, "sha256:ee": inlineUnit},
			kept:    []string{buildRootLayer, sourcesLayer}, packedSources: []string{"sha256:a2"}, wantRoots: []string{seedObject, otherRoot}},
		{name: "most of the sources layer unused", buildRoot: otherRoot, builder: builder, result: "Offered",
			sources: map[string]string{"sha256:aa": sudoRPM, "sha256:tt": tmuxRPM, "sha256:ee": inlineUnit},
			kept:    []string{buildRootLayer}, packedSources: []string{"sha256:aa", "sha256:tt"}, wantRoots: []string{seedObject, otherRoot}},
		{name: "another builder", buildRoot: seedObject, builder: otherBuilder, result: "Rejected",
			sources: map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM, "sha256:ee": inlineUnit},
			kept:    []string{sourcesLayer}, wantRoots: []string{seedObject}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publication := publishSeed(t, builtStore(t, tc.buildRoot, tc.sources), offeredSeed{ref: seedRepo + firstDigest, path: mount, result: tc.result}, tc.builder, "2026-12-11T03:00:00Z")
			if tc.wantNothing {
				// The build root came from the seed: there is nothing to publish.
				if publication.layout != "" || publication.ref != "" || publication.result != "Reused" {
					t.Fatalf("publication %+v (pushed %t), want Reused and nothing pushed", publication, publication.layout != "")
				}
				return
			}
			if publication.layout == "" {
				t.Fatal("a build that missed the seed published nothing")
			}
			digest, manifest, brought := registry.push(t, publication.layout)
			if publication.result != "Published" || publication.ref != seedRepo+digest {
				t.Errorf("publication = %+v, want Published with %s", publication, digest)
			}
			layers := layerDigests(manifest)
			if !slices.Equal(layers[:len(tc.kept)], tc.kept) {
				t.Errorf("layers = %v, want the kept ones first, in the first seed's order: %v", layers, tc.kept)
			}
			for _, old := range []string{buildRootLayer, sourcesLayer} {
				if slices.Contains(layers, old) != slices.Contains(tc.kept, old) {
					t.Errorf("layer %s kept: %t, want %t", old[:15], slices.Contains(layers, old), slices.Contains(tc.kept, old))
				}
				if slices.Contains(brought, old) {
					t.Errorf("layer %s of the first seed was pushed again", old[:15])
				}
			}
			description := describedSeed(t, registry.mount(t, manifest))
			if got := description.buildRoots(); !slices.Equal(got, tc.wantRoots) {
				t.Errorf("build roots = %v, want %v", got, tc.wantRoots)
			}
			var packedSources []string
			for _, layer := range description.Layers {
				if !slices.Contains(tc.kept, layer.Digest) {
					packedSources = append(packedSources, slices.Collect(maps.Keys(layer.Sources))...)
				}
			}
			slices.Sort(packedSources)
			if !slices.Equal(packedSources, tc.packedSources) {
				t.Errorf("packed sources %v, want %v", packedSources, tc.packedSources)
			}
		})
	}
}

// The image is built before the seed is published, so a seed that cannot be
// pushed leaves the build as it was, publishes nothing and reports why.
func TestPublishSeedFailureOnlyWarns(t *testing.T) {
	build := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM})
	out := runSeedScript(t, `log_elapsed() { :; }
seed_builder() { echo "$TEST_BUILDER"; }
create_service_account_auth() { : > "$2"; }
copy_to_registry() { echo "unauthorized" >&2; return 1; }
seed_outcome
publish_seed
printf 'publication: %s\n' "${SEED_PUBLICATION:-null}"`,
		"SEED_PUBLISH_REF=registry/builds/aib-seed:autosd-amd64-traditional-71077049", "SEED_REF=", "BUILD_DIR="+build, "TEST_BUILDER="+builder,
		"AIB_IMAGE_PINNED=registry/aib@sha256:"+strings.Repeat("a", 64), "DISTRO=autosd", "TARGET=rpi4", "ARCH=x86_64",
		"PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
	want := `publication: {"result":"Failed","message":"could not push the seed to registry/builds/aib-seed:autosd-amd64-traditional-71077049"}`
	if !strings.Contains(out, "WARNING: did not publish the seed") || !strings.Contains(out, want) {
		t.Fatalf("a failed push:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(build, "seed-publish")); !os.IsNotExist(err) {
		t.Errorf("the packed seed was left in the build directory: %v", err)
	}
}

// A seed is shared by every build of its tag, so it holds only packages from
// the repositories the distro and target define. A build that downloads any
// file from elsewhere, such as an OCI or workspace repository, a repository
// of its own or one that needs credentials, publishes nothing but may still
// use the seed. So does a build with a source a seed check does not know,
// which might feed its build root. Container images never reach a seed.
func TestPublishSeedOnlyFromTheDistroAndTarget(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		item       any
		published  bool
	}{
		{name: "distro repository", kind: "org.osbuild.curl", item: distroRepo + "Packages/l/libstdc%2B%2B-14.2.1-1.el10.x86_64.rpm", published: true},
		{name: "target repository", kind: "org.osbuild.curl", item: targetRepo + "pi4-firmware-blob-1-1.noarch.rpm", published: true},
		{name: "distro debug repository", kind: "org.osbuild.curl", item: "https://autosd.example.com/AutoSD/x86_64/debug/Packages/gdb-debuginfo.rpm", published: true},
		{name: "container image", kind: "org.osbuild.skopeo", item: map[string]any{"image": map[string]any{"name": "quay.io/me/app", "digest": "sha256:" + strings.Repeat("d", 64)}}, published: true},
		{name: "OCI repository", kind: "org.osbuild.curl", item: "file:///extra-repos/oci-repo/Packages/mine-1-1.x86_64.rpm"},
		{name: "workspace repository", kind: "org.osbuild.curl", item: "http://10.0.0.1:8080/mine-1-1.x86_64.rpm"},
		{name: "own repository on the distro's host", kind: "org.osbuild.curl", item: "https://autosd.example.com/private/mine-1-1.x86_64.rpm"},
		{name: "path leaving the distro repository", kind: "org.osbuild.curl", item: distroRepo + "../../../private/mine-1-1.x86_64.rpm"},
		{name: "encoded path leaving the distro repository", kind: "org.osbuild.curl", item: distroRepo + "%2e%2e/%2e%2e/private/mine-1-1.x86_64.rpm"},
		{name: "plain http to the distro's host", kind: "org.osbuild.curl", item: "http://autosd.example.com/AutoSD/x86_64/os/Packages/mine-1-1.x86_64.rpm"},
		{name: "entitled repository", kind: "org.osbuild.curl", item: map[string]any{"url": distroRepo + "Packages/mine-1-1.x86_64.rpm", "secrets": map[string]any{"name": "org.osbuild.rhsm"}}},
		{name: "distro repository with a token", kind: "org.osbuild.curl", item: distroRepo + "Packages/mine-1-1.x86_64.rpm?token=s3cr3t"},
		{name: "repository that needs no URL", kind: "org.osbuild.librepo", item: map[string]any{"path": "Packages/mine-1-1.x86_64.rpm", "mirror": "rhivos"}},
		{name: "long URL", kind: "org.osbuild.curl", item: "https://mine.example.com/" + strings.Repeat("p", 4000) + ".rpm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM})
			withSource(t, build, tc.kind, "sha256:"+strings.Repeat("f", 64), tc.item)
			publication := publishSeed(t, build, offeredSeed{}, builder, "2026-12-10T03:00:00Z")
			if got := publication.layout != "" && publication.ref != ""; got != tc.published {
				t.Fatalf("published %q (pushed %t), want published %t\n%s", publication.ref, publication.layout != "", tc.published, publication.log)
			}
			if !tc.published && (!strings.Contains(publication.log, "seed: not published: the build used") || strings.Contains(publication.log, "WARNING")) {
				t.Errorf("a build with a repository of its own failed to publish instead of declining:\n%s", publication.log)
			}
			wantResult := map[bool]string{true: "Published", false: "Private"}[tc.published]
			if publication.result != wantResult || !tc.published && !strings.HasPrefix(publication.message, "the build used ") {
				t.Errorf("publication = %+v, want %s and, unless published, the source it used", publication, wantResult)
			}
			// The message is a task result, and a step's results share
			// Tekton's 4 KiB termination message.
			if len(publication.message) > maxSeedMessage {
				t.Errorf("message is %d bytes, want at most %d", len(publication.message), maxSeedMessage)
			}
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
			build := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM})
			withSource(t, build, "org.osbuild.curl", "sha256:"+strings.Repeat("f", 64), tc.item)
			publication := publishSeed(t, build, offeredSeed{}, builder, "2026-12-10T03:00:00Z")
			if publication.result != "Private" || !strings.HasPrefix(publication.message, "the build used https://mine.example.com/rpms/mine-1-1.x86_64.rpm, ") {
				t.Errorf("publication = %+v, want Private and the source it used", publication)
			}
			if strings.Contains(publication.message+publication.log, "s3cr3t") {
				t.Errorf("the build shows the repository's credentials: %q\n%s", publication.message, publication.log)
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
			build := builtStore(t, seedObject, map[string]string{"sha256:aa": sudoRPM})
			withSource(t, build, "org.osbuild.curl", "sha256:"+strings.Repeat("f", 64), tc.item)
			env := []string{"SEED_REPOSITORIES=" + tc.shared}
			if tc.aibFails {
				env = append(env, "TEST_AIB_FAILS=1")
			}
			publication := publishSeed(t, build, offeredSeed{}, builder, "2026-12-10T03:00:00Z", env...)
			if got := publication.layout != "" && publication.ref != ""; got != tc.published {
				t.Fatalf("published %q (pushed %t), want published %t\n%s", publication.ref, publication.layout != "", tc.published, publication.log)
			}
			if !tc.published && !strings.Contains(publication.log, "seed: not published: the build used") {
				t.Errorf("the build did not say why it published nothing:\n%s", publication.log)
			}
			if want := map[bool]string{true: "Published", false: "Private"}[tc.published]; publication.result != want {
				t.Errorf("publication result = %q, want %s", publication.result, want)
			}
			if warned := strings.Contains(publication.log, "WARNING: AIB could not name the repositories"); warned != tc.aibFails {
				t.Errorf("warned that AIB named no repositories: %t, want %t\n%s", warned, tc.aibFails, publication.log)
			}
		})
	}
}

// The repositories a seed may hold packages from are those AIB composes for
// the build's distro, target and architecture alone: none of the build's
// manifest, defines or extra arguments, which may point the distro's own
// repositories elsewhere, reach the reference compose.
func TestSeedReferenceHasNoInputsOfTheBuild(t *testing.T) {
	build, tools, d := t.TempDir(), fakeTools(t), t.TempDir()
	out := runSeedScript(t, `CUSTOM_DEFS_ARGS=(--define distro_baseurl=https://mine.example.com)
AIB_EXTRA_ARGS=(--extra-repo https://mine.example.com/repo)
MANIFEST_FILE=/workspace/mine.aib.yml
seed_reference "$TEST_DIR"`,
		"BUILD_DIR="+build, "TEST_DIR="+d, "DISTRO=autosd", "TARGET=rpi4", "ARCH=x86_64", "PATH="+tools+":"+os.Getenv("PATH"))
	args, _ := os.ReadFile(filepath.Join(tools, "aib-dev.args"))
	want := []string{"list-rpms", "--distro", "autosd", "--target", "rpi4", "--arch", "x86_64", "--cache", build + "/dnf-cache",
		"--dump-variables", d + "/reference.aib.yml"}
	if got := strings.Split(strings.TrimSpace(string(args)), "\n"); !slices.Equal(got, want) {
		t.Errorf("reference compose = %q, want %q\n%s", got, want, out)
	}
	if manifest, _ := os.ReadFile(filepath.Join(tools, "aib-dev.manifest")); string(manifest) != "name: seed-reference\n" {
		t.Errorf("reference manifest = %q, want only a name", manifest)
	}
	if reference, _ := os.ReadFile(filepath.Join(d, "reference.out")); !strings.HasPrefix(string(reference), "{\n") {
		t.Errorf("reference output = %q, want the variables AIB printed", reference)
	}
}

// The first build of a tag finds no image there, which is how every seed
// starts, so skopeo's error for it stays out of the build's log.
func TestPublishSeedReadsATagNeverPushedQuietly(t *testing.T) {
	sources := map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM}
	publication := publishSeed(t, builtStore(t, seedObject, sources), offeredSeed{}, builder, "2026-12-11T03:00:00Z")
	if publication.layout == "" || publication.result != "Published" {
		t.Fatalf("publication = %+v, want the first seed pushed\n%s", publication, publication.log)
	}
	if strings.Contains(publication.log, "level=fatal") || strings.Contains(publication.log, "WARNING") {
		t.Errorf("skopeo's error is in the build's log:\n%s", publication.log)
	}
}

// A build adds its build root to the seed it started from, so it pushes only
// while the tag still names that seed: pushing over a seed another build
// published since would drop the build root and sources that build added,
// and builds of a tag's variants that run together would keep dropping each
// other's. A build that finds the tag moved publishes nothing; a later build,
// starting from the new seed, adds its build root. A tag that cannot be read
// may have moved too, so the build publishes nothing and warns why.
func TestPublishSeedOnlyOverTheSeedItStartedFrom(t *testing.T) {
	registry := newSeedRegistry(t)
	sources := map[string]string{"sha256:aa": sudoRPM, "sha256:kk": kernelRPM}
	first, firstManifest, _ := registry.push(t, publishSeed(t, builtStore(t, seedObject, sources), offeredSeed{}, builder, "2026-12-10T03:00:00Z").layout)
	offered := offeredSeed{ref: seedRepo + first, path: registry.mount(t, firstManifest), result: "Offered"}
	const refused = "unauthorized: authentication required"
	for _, tc := range []struct {
		name    string
		offered offeredSeed
		env     []string
		result  string
	}{
		{name: "tag names the offered seed", offered: offered, result: "Published"},
		{name: "another build published since", offered: offered, env: []string{"TEST_TAG=" + tagNaming(t, "sha256:"+strings.Repeat("e", 64))}, result: "Superseded"},
		{name: "another build published the first seed", env: []string{"TEST_TAG=" + tagNaming(t, first)}, result: "Superseded"},
		{name: "tag cannot be read", offered: offered, env: []string{"TEST_TAG=", "TEST_TAG_ERROR=" + refused}, result: "Failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publication := publishSeed(t, builtStore(t, strings.Repeat("c", 64), sources), tc.offered, builder, "2026-12-11T03:00:00Z", tc.env...)
			if publication.result != tc.result {
				t.Fatalf("publication = %+v, want %s\n%s", publication, tc.result, publication.log)
			}
			if pushed, want := publication.layout != "", tc.result == "Published"; pushed != want {
				t.Errorf("pushed %t, want %t\n%s", pushed, want, publication.log)
			}
			warning := "WARNING: could not read the seed's tag registry/builds/aib-seed:autosd-amd64-traditional-71077049: "
			if warned := strings.Contains(publication.log, warning) && strings.Contains(publication.log, refused); warned != (tc.result == "Failed") {
				t.Errorf("warned %t that the tag could not be read\n%s", warned, publication.log)
			}
		})
	}
}

// maxSeedMessage bounds why a build did not publish, so that a long source
// URL cannot push the build step's results past Tekton's limit.
const maxSeedMessage = 256

// A build whose manifest has no build root to find has nothing to publish,
// and reports why.
func TestPublishSeedWithoutABuildRoot(t *testing.T) {
	out := runSeedScript(t, `SEED_RESULT=Offered SEED_BUILD_ROOT=
publish_seed
printf '%s' "${SEED_PUBLICATION:-null}"`,
		"SEED_PUBLISH_REF=registry/builds/aib-seed:autosd-amd64-traditional-71077049", "BUILD_DIR="+t.TempDir(), "PATH="+fakeTools(t)+":"+os.Getenv("PATH"))
	if want := `{"result":"Failed","message":"no build root found in the build's osbuild manifest"}`; !strings.HasSuffix(out, want) {
		t.Fatalf("publication of a build without a build root:\n%s\nwant %s", out, want)
	}
}
