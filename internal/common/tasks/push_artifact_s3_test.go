package tasks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/s3meta"
)

// awsStub records "aws s3 cp SRC s3://BUCKET/KEY" uploads as files under
// $S3_STUB_ROOT/BUCKET/KEY, so tests can inspect the resulting bucket layout.
// The headers sent with each upload go to $S3_STUB_META/BUCKET/KEY as
// {"contentType": ..., "metadata": {...}}, and object tags to
// $S3_STUB_TAGS/BUCKET/KEY. S3_STUB_DENY_TAGGING=true makes tagging fail.
const awsStub = `#!/bin/bash
case "$1 $2" in
  "s3 ls") exit 0 ;;
  "s3 cp")
    shift 2
    content_type="" metadata="{}"
    while [ $# -gt 2 ]; do
      case "$1" in
        --content-type) content_type="$2"; shift 2 ;;
        --metadata) metadata="$2"; shift 2 ;;
        --region|--storage-class|--endpoint-url) shift 2 ;;
        *) shift ;;
      esac
    done
    key="${2#s3://}"
    mkdir -p "$(dirname "$S3_STUB_ROOT/$key")" "$(dirname "$S3_STUB_META/$key")"
    cp "$1" "$S3_STUB_ROOT/$key"
    printf '{"contentType":"%s","metadata":%s}' "$content_type" "$metadata" > "$S3_STUB_META/$key"
    ;;
  "s3api put-object-tagging")
    [ "$S3_STUB_DENY_TAGGING" = true ] && { echo "AccessDenied" >&2; exit 254; }
    shift 2
    while [ $# -gt 0 ]; do
      case "$1" in
        --bucket) bucket="$2"; shift 2 ;;
        --key) key="$2"; shift 2 ;;
        --tagging) tagging="${2#file://}"; shift 2 ;;
        *) shift ;;
      esac
    done
    mkdir -p "$(dirname "$S3_STUB_TAGS/$bucket/$key")"
    cp "$tagging" "$S3_STUB_TAGS/$bucket/$key"
    ;;
  *) echo "unexpected aws call: $*" >&2; exit 1 ;;
esac
`

type s3PushResult struct {
	objects map[string]string // key -> content
	headers map[string]string // key -> {"contentType","metadata"} JSON
	tags    map[string]string // key -> TagSet JSON
	url     string
	results map[string]string // Tekton result name -> value
	shared  []string          // files left in the shared workspace
}

// pushArtifactS3Env configures one run of push_artifact_s3.sh.
type pushArtifactS3Env struct {
	authDir string   // stands in for the s3-auth workspace; empty means not mounted
	caDir   string   // stands in for the custom CA mount; empty means not mounted
	env     []string // added to the script environment
}

// execPushArtifactS3 runs the script in a fresh workspace holding files and
// returns the shared workspace and Tekton results directories.
func execPushArtifactS3(t *testing.T, files map[string]string, cfg pushArtifactS3Env) (shared, results string) {
	t.Helper()
	dir := t.TempDir()
	shared = filepath.Join(dir, "shared")
	results = filepath.Join(dir, "results")
	for _, d := range []string{shared, results} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		path := filepath.Join(shared, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if cfg.authDir == "" {
		cfg.authDir = filepath.Join(dir, "no-s3-auth")
	}
	if cfg.caDir == "" {
		cfg.caDir = filepath.Join(dir, "no-ca")
	}

	script := "emit_progress() { :; }\n" + oci.Get().ShellVars() + "\n" + artifactHelpersScript + "\n" + strings.NewReplacer(
		"/workspace/shared", shared,
		"/workspace/s3-auth", cfg.authDir,
		"/etc/pki/ca-trust/custom", cfg.caDir,
		"/tekton/results", results,
	).Replace(pushArtifactS3Script)
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(withoutAWSEnv(os.Environ()), cfg.env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("push_artifact_s3.sh failed: %v\n%s", err, out)
	}
	return shared, results
}

func runPushArtifactS3(t *testing.T, prefix, artifact string, files map[string]string, extraEnv ...string) s3PushResult {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	root := filepath.Join(dir, "bucket")
	meta := filepath.Join(dir, "meta")
	tags := filepath.Join(dir, "tags")
	for _, d := range []string{bin, root, meta, tags} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(awsStub), 0o755); err != nil {
		t.Fatal(err)
	}
	shared, results := execPushArtifactS3(t, files, pushArtifactS3Env{env: append([]string{
		"PATH=" + bin + ":" + os.Getenv("PATH"),
		"S3_STUB_ROOT=" + root,
		"S3_STUB_META=" + meta,
		"S3_STUB_TAGS=" + tags,
		"S3_BUCKET=bucket",
		"S3_PREFIX=" + prefix,
		"S3_ENDPOINT=",
		"S3_REGION=us-east-1",
		"S3_INSECURE=false",
		"ARTIFACT_FILE=" + artifact,
	}, extraEnv...)})

	res := s3PushResult{objects: map[string]string{}, headers: map[string]string{}, tags: map[string]string{}, results: map[string]string{}}
	bucket := filepath.Join(root, "bucket")
	walk := func(base string, visit func(rel string, content []byte)) {
		t.Helper()
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(base, path)
			if err != nil {
				return err
			}
			visit(filepath.ToSlash(rel), content)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	walk(bucket, func(rel string, content []byte) { res.objects[rel] = string(content) })
	if _, err := os.Stat(filepath.Join(meta, "bucket")); err == nil {
		walk(filepath.Join(meta, "bucket"), func(rel string, content []byte) { res.headers[rel] = string(content) })
	}
	if _, err := os.Stat(filepath.Join(tags, "bucket")); err == nil {
		walk(filepath.Join(tags, "bucket"), func(rel string, content []byte) { res.tags[rel] = string(content) })
	}
	walk(results, func(rel string, content []byte) { res.results[rel] = string(content) })
	walk(shared, func(rel string, _ []byte) { res.shared = append(res.shared, rel) })
	sort.Strings(res.shared)
	url, err := os.ReadFile(filepath.Join(results, "S3_URL"))
	if err != nil {
		t.Fatal(err)
	}
	res.url = string(url)
	return res
}

func sha256Line(content, name string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

func objectKeys(objects map[string]string) []string {
	keys := make([]string, 0, len(objects))
	for key := range objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Every uploaded artifact gets a sha256sum-format sidecar named after the
// object, so consumers can verify a download with "sha256sum -c".
func TestPushArtifactS3UploadsChecksumSidecars(t *testing.T) {
	t.Run("single file", func(t *testing.T) {
		res := runPushArtifactS3(t, "builds/b1/", "autosd-qemu.raw.xz", map[string]string{
			"autosd-qemu.raw.xz": "disk",
		})
		takeMetadata(t, &res, "builds/b1/autosd-qemu.raw.xz.metadata.json")
		want := map[string]string{
			"builds/b1/autosd-qemu.raw.xz":        "disk",
			"builds/b1/autosd-qemu.raw.xz.sha256": sha256Line("disk", "autosd-qemu.raw.xz"),
		}
		if got := objectKeys(res.objects); strings.Join(got, ",") != strings.Join(objectKeys(want), ",") {
			t.Fatalf("objects = %v, want %v", got, objectKeys(want))
		}
		for key, content := range want {
			if res.objects[key] != content {
				t.Errorf("%s = %q, want %q", key, res.objects[key], content)
			}
		}
		if res.url != "s3://bucket/builds/b1/autosd-qemu.raw.xz" {
			t.Errorf("S3_URL = %q", res.url)
		}
		if strings.Join(res.shared, ",") != "autosd-qemu.raw.xz" {
			t.Errorf("shared workspace gained files: %v", res.shared)
		}
	})

	t.Run("separate partitions", func(t *testing.T) {
		parts := "autosd-ride4.simg.tar.xz-parts/"
		res := runPushArtifactS3(t, "ws/RideSX4/key.aboot", "autosd-ride4.simg.tar.xz", map[string]string{
			parts + "boot_a.simg.xz":        "boot",
			parts + "boot_a.simg.xz.size":   "4",
			parts + "system_a.simg.xz":      "system",
			parts + "system_a.simg.xz.size": "6",
			parts + "aib-manifest.yml":      "name: x",
		})
		takeMetadata(t, &res, "ws/RideSX4/key.aboot/autosd-ride4.simg.tar.xz.metadata.json")
		want := map[string]string{
			"ws/RideSX4/key.aboot/boot_a.simg.xz":          "boot",
			"ws/RideSX4/key.aboot/boot_a.simg.xz.sha256":   sha256Line("boot", "boot_a.simg.xz"),
			"ws/RideSX4/key.aboot/system_a.simg.xz":        "system",
			"ws/RideSX4/key.aboot/system_a.simg.xz.sha256": sha256Line("system", "system_a.simg.xz"),
		}
		if got := objectKeys(res.objects); strings.Join(got, ",") != strings.Join(objectKeys(want), ",") {
			t.Fatalf("objects = %v, want %v", got, objectKeys(want))
		}
		for key, content := range want {
			if res.objects[key] != content {
				t.Errorf("%s = %q, want %q", key, res.objects[key], content)
			}
		}
		if res.url != "s3://bucket/ws/RideSX4/key.aboot/" {
			t.Errorf("S3_URL = %q", res.url)
		}
		if len(res.shared) != 5 {
			t.Errorf("shared workspace changed: %v", res.shared)
		}
	})
}

// takeMetadata removes the metadata document at key from res.objects and
// returns it parsed, failing when it is missing or invalid.
func takeMetadata(t *testing.T, res *s3PushResult, key string) *s3meta.Document {
	t.Helper()
	raw, ok := res.objects[key]
	if !ok {
		t.Fatalf("no metadata document at %s; objects: %v", key, objectKeys(res.objects))
	}
	delete(res.objects, key)
	doc, err := s3meta.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("metadata document: %v\n%s", err, raw)
	}
	if want := "s3://bucket/" + key; res.results["S3_METADATA_URL"] != want {
		t.Errorf("S3_METADATA_URL = %q, want %q", res.results["S3_METADATA_URL"], want)
	}
	sum := sha256.Sum256([]byte(raw))
	if want := "sha256:" + hex.EncodeToString(sum[:]); res.results["S3_METADATA_DIGEST"] != want {
		t.Errorf("S3_METADATA_DIGEST = %q, want %q", res.results["S3_METADATA_DIGEST"], want)
	}
	return doc
}

type s3Headers struct {
	ContentType string            `json:"contentType"`
	Metadata    map[string]string `json:"metadata"`
}

func headersOf(t *testing.T, res s3PushResult, key string) s3Headers {
	t.Helper()
	var h s3Headers
	if err := json.Unmarshal([]byte(res.headers[key]), &h); err != nil {
		t.Fatalf("headers for %s: %v (%q)", key, err, res.headers[key])
	}
	return h
}

func tagsOf(t *testing.T, res s3PushResult, key string) map[string]string {
	t.Helper()
	var set struct {
		TagSet []struct{ Key, Value string }
	}
	if err := json.Unmarshal([]byte(res.tags[key]), &set); err != nil {
		t.Fatalf("tags for %s: %v (%q)", key, err, res.tags[key])
	}
	tags := map[string]string{}
	for _, tag := range set.TagSet {
		tags[tag.Key] = tag.Value
	}
	return tags
}

func digestOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

var buildEnv = []string{
	"DISTRO=autosd",
	"TARGET=ridesx4",
	"ARCH=aarch64",
	"EXPORT_FORMAT=aboot.simg",
	"BUILD_MODE=image",
	"BUILDER_IMAGE=quay.io/example/builder@sha256:" + strings.Repeat("a", 64),
	"AIB_VERSION=1.3.8",
	"AIB_IMAGE=quay.io/centos-sig-automotive/automotive-image-builder:1.3.8",
	"AIB_COMMAND=aib build --target ridesx4\n  --export aboot.simg",
	"TASK_BUNDLE_REF=quay.io/example/tasks@sha256:" + strings.Repeat("b", 64),
	"CUSTOM_DEFINES=a=1\nb=2",
	"AIB_EXTRA_ARGS=--verbose",
	"SECURE_BUILD=true",
	"REPRODUCIBLE=false",
	"ARTIFACT_INTEGRITY_DIGEST=sha256:" + strings.Repeat("c", 64),
	"OPERATOR_VERSION=v0.4.0",
	"IMAGEBUILD_NAME=nightly-ride",
	"IMAGEBUILD_NAMESPACE=team-a",
	"PIPELINERUN_NAME=nightly-ride-run",
}

// The metadata document mirrors the OCI manifest: build annotations under the
// same keys, plus one entry per object with digest, size and layer annotations.
func TestPushArtifactS3RecordsBuildMetadata(t *testing.T) {
	ann := oci.Get().AnnotationKey
	t.Run("separate partitions", func(t *testing.T) {
		parts := "autosd-ride4.simg.tar.xz-parts/"
		res := runPushArtifactS3(t, "ws/b1", "autosd-ride4.simg.tar.xz", map[string]string{
			parts + "boot_a.simg.xz":      "boot",
			parts + "boot_a.simg.xz.size": "4096",
			parts + "qm_var.simg.xz":      "qm",
		}, buildEnv...)
		metaKey := "ws/b1/autosd-ride4.simg.tar.xz.metadata.json"
		doc := takeMetadata(t, &res, metaKey)

		assertBuildAnnotations(t, doc)
		assertPartitionArtifacts(t, doc)
		assertHeadersAndTags(t, res, metaKey)
	})

	t.Run("single file without build parameters", func(t *testing.T) {
		res := runPushArtifactS3(t, "", "disk.qcow2", map[string]string{"disk.qcow2": "q"})
		doc := takeMetadata(t, &res, "disk.qcow2.metadata.json")
		if doc.ArtifactType != "application/vnd.automotive.disk.qcow2" || len(doc.Artifacts) != 1 ||
			doc.Artifacts[0].Digest != digestOf("q") || doc.Artifacts[0].Key != "disk.qcow2" {
			t.Errorf("document = %+v", doc)
		}
		if _, ok := doc.Artifacts[0].Annotations[ann("partition")]; ok {
			t.Error("single-file artifact has a partition annotation")
		}
		if len(res.tags) != 0 {
			t.Errorf("tagged objects without any tag values: %v", objectKeys(res.tags))
		}
	})
}

// S3 caps user metadata at 2 KB per object; long values are dropped from the
// headers rather than failing the upload.
func TestPushArtifactS3KeepsHeadersUnderLimit(t *testing.T) {
	env := append([]string{}, buildEnv...)
	env = append(env, "BUILDER_IMAGE=quay.io/"+strings.Repeat("x", 1500), "AIB_IMAGE=quay.io/"+strings.Repeat("y", 1500))
	res := runPushArtifactS3(t, "", "disk.raw", map[string]string{"disk.raw": "r"}, env...)
	h := headersOf(t, res, "disk.raw")
	size := 0
	for k, v := range h.Metadata {
		size += len(k) + len(v)
	}
	if size > 2048 {
		t.Errorf("headers total %d bytes", size)
	}
	if h.Metadata["sha256"] == "" || h.Metadata["distro"] != "autosd" {
		t.Errorf("high-priority headers dropped: %v", h.Metadata)
	}
	doc := takeMetadata(t, &res, "disk.raw.metadata.json")
	if doc.Annotations[oci.Get().AnnotationKey("builder-image")] != "quay.io/"+strings.Repeat("x", 1500) {
		t.Error("document lost the long builder-image")
	}
}

// Without s3:PutObjectTagging the push still succeeds, untagged.
func TestPushArtifactS3ToleratesTaggingDenied(t *testing.T) {
	env := append([]string{"S3_STUB_DENY_TAGGING=true"}, buildEnv...)
	res := runPushArtifactS3(t, "", "disk.raw", map[string]string{"disk.raw": "r"}, env...)
	takeMetadata(t, &res, "disk.raw.metadata.json")
	if res.objects["disk.raw"] != "r" || len(res.tags) != 0 {
		t.Errorf("objects %v, tags %v", objectKeys(res.objects), objectKeys(res.tags))
	}
}

// Every build value the script records reaches it as an env var bound to a
// task param, and the pipeline binds every such param.
func TestPushArtifactS3TaskWiresBuildMetadata(t *testing.T) {
	task := GeneratePushArtifactS3Task("ns", nil)
	params := map[string]bool{}
	for _, p := range task.Spec.Params {
		params[p.Name] = true
	}
	env := map[string]string{}
	for _, e := range task.Spec.Steps[0].Env {
		env[e.Name] = e.Value
	}
	for _, kv := range buildEnv {
		name, _, _ := strings.Cut(kv, "=")
		value, ok := env[name]
		if !ok {
			t.Errorf("step env lacks %s", name)
			continue
		}
		param := strings.TrimSuffix(strings.TrimPrefix(value, "$(params."), ")")
		if !params[param] {
			t.Errorf("%s = %q names no task param", name, value)
		}
	}
	results := map[string]bool{}
	for _, r := range task.Spec.Results {
		results[r.Name] = true
	}
	for _, r := range []string{"S3_URL", "S3_METADATA_URL", "S3_METADATA_DIGEST"} {
		if !results[r] {
			t.Errorf("task lacks result %s", r)
		}
	}

	pipeline := GenerateTektonPipeline("p", "ns", nil)
	declared := map[string]bool{}
	for _, p := range pipeline.Spec.Params {
		declared[p.Name] = true
	}
	for _, pt := range pipeline.Spec.Tasks {
		if pt.Name != "push-disk-artifact-s3" {
			continue
		}
		bound := map[string]string{}
		for _, p := range pt.Params {
			bound[p.Name] = p.Value.StringVal
		}
		for _, p := range s3MetadataParams {
			value, ok := bound[p.name]
			if !ok {
				t.Errorf("pipeline does not bind %s", p.name)
				continue
			}
			if ref, isParam := strings.CutPrefix(value, "$(params."); isParam && !declared[strings.TrimSuffix(ref, ")")] {
				t.Errorf("%s binds undeclared pipeline param %s", p.name, value)
			}
		}
		return
	}
	t.Fatal("pipeline has no push-disk-artifact-s3 task")
}

func assertBuildAnnotations(t *testing.T, doc *s3meta.Document) {
	t.Helper()
	ann := oci.Get().AnnotationKey
	for key, want := range map[string]string{
		ann("distro"):                    "autosd",
		ann("target"):                    "ridesx4",
		ann("arch"):                      "aarch64",
		ann("multi-layer"):               "true",
		ann("parts"):                     "boot_a.simg.xz,qm_var.simg.xz",
		ann("aib-version"):               "1.3.8",
		ann("aib-command"):               "aib build --target ridesx4\n  --export aboot.simg",
		ann("custom-defines"):            "a=1\nb=2",
		ann("operator-version"):          "v0.4.0",
		ann("imagebuild-name"):           "nightly-ride",
		ann("imagebuild-namespace"):      "team-a",
		ann("pipelinerun-name"):          "nightly-ride-run",
		ann("secure-build"):              "true",
		ann("artifact-integrity-digest"): "sha256:" + strings.Repeat("c", 64),
	} {
		if doc.Annotations[key] != want {
			t.Errorf("annotation %s = %q, want %q", key, doc.Annotations[key], want)
		}
	}
	if doc.Annotations["org.opencontainers.image.created"] == "" || doc.Created == "" {
		t.Error("no upload time recorded")
	}
	known := map[string]bool{}
	for _, k := range oci.Get().AllManifestAnnotationKeys() {
		known[ann(k.Key)] = true
	}
	for _, k := range oci.Get().Annotations.Manifest.Standard {
		known[k.Key] = true
	}
	for key := range doc.Annotations {
		if !known[key] {
			t.Errorf("annotation %s is not in the OCI annotation spec", key)
		}
	}
}

func assertPartitionArtifacts(t *testing.T, doc *s3meta.Document) {
	t.Helper()
	ann := oci.Get().AnnotationKey
	if doc.ArtifactType != "application/vnd.automotive.disk.simg" {
		t.Errorf("artifactType = %q", doc.ArtifactType)
	}
	if len(doc.Artifacts) != 2 {
		t.Fatalf("artifacts = %+v", doc.Artifacts)
	}
	boot, qm := doc.Artifacts[0], doc.Artifacts[1]
	if boot.Key != "ws/b1/boot_a.simg.xz" || boot.Digest != digestOf("boot") || boot.Size != 4 ||
		boot.MediaType != "application/vnd.automotive.disk.simg+xz" {
		t.Errorf("boot artifact = %+v", boot)
	}
	if boot.Annotations[ann("partition")] != "boot_a" || boot.Annotations[ann("decompressed-size")] != "4096" ||
		boot.Annotations["org.opencontainers.image.title"] != "boot_a.simg.xz" {
		t.Errorf("boot layer annotations = %v", boot.Annotations)
	}
	if qm.Annotations[ann("partition")] != "system_b" {
		t.Errorf("qm_var on ridesx4 maps to partition %q, want system_b", qm.Annotations[ann("partition")])
	}
	if doc.Storage.Bucket != "bucket" || doc.Storage.Prefix != "ws/b1" || doc.Storage.Region != "us-east-1" {
		t.Errorf("storage = %+v", doc.Storage)
	}
}

func assertHeadersAndTags(t *testing.T, res s3PushResult, metaKey string) {
	t.Helper()
	h := headersOf(t, res, "ws/b1/boot_a.simg.xz")
	if h.ContentType != "application/vnd.automotive.disk.simg+xz" {
		t.Errorf("boot content type = %q", h.ContentType)
	}
	for key, want := range map[string]string{
		"sha256":           digestOf("boot")[len("sha256:"):],
		"partition":        "boot_a",
		"distro":           "autosd",
		"operator-version": "v0.4.0",
		"aib-version":      "1.3.8",
		"imagebuild-name":  "nightly-ride",
		"metadata-key":     metaKey,
	} {
		if h.Metadata[key] != want {
			t.Errorf("boot x-amz-meta-%s = %q, want %q", key, h.Metadata[key], want)
		}
	}
	if _, ok := h.Metadata["aib-command"]; ok {
		t.Error("multi-line aib-command belongs in the document, not in headers")
	}
	if got := headersOf(t, res, metaKey).ContentType; got != s3meta.MediaType {
		t.Errorf("metadata content type = %q", got)
	}
	if got := headersOf(t, res, "ws/b1/boot_a.simg.xz.sha256").ContentType; got != "text/plain" {
		t.Errorf("checksum content type = %q", got)
	}

	for _, key := range []string{"ws/b1/boot_a.simg.xz", "ws/b1/boot_a.simg.xz.sha256", metaKey} {
		tags := tagsOf(t, res, key)
		if tags["distro"] != "autosd" || tags["imagebuild-name"] != "nightly-ride" || tags["operator-version"] != "v0.4.0" {
			t.Errorf("tags on %s = %v", key, tags)
		}
		if len(tags) > 10 {
			t.Errorf("%d tags on %s; S3 allows 10", len(tags), key)
		}
	}
}
