package tasks

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// awsStub records "aws s3 cp SRC s3://BUCKET/KEY" uploads as files under
// $S3_STUB_ROOT/BUCKET/KEY, so tests can inspect the resulting bucket layout.
const awsStub = `#!/bin/bash
case "$1 $2" in
  "s3 ls") exit 0 ;;
  "s3 cp")
    src="${@: -2:1}"
    dest="${@: -1}"
    path="$S3_STUB_ROOT/${dest#s3://}"
    mkdir -p "$(dirname "$path")"
    cp "$src" "$path"
    ;;
  *) echo "unexpected aws call: $*" >&2; exit 1 ;;
esac
`

type s3PushResult struct {
	objects map[string]string // key -> content
	url     string
	listing string   // S3_OBJECTS result: "<name>\t<hex>" per line
	shared  []string // files left in the shared workspace
}

func runPushArtifactS3(t *testing.T, prefix, artifact string, files map[string]string) s3PushResult {
	t.Helper()
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	results := filepath.Join(dir, "results")
	bin := filepath.Join(dir, "bin")
	root := filepath.Join(dir, "bucket")
	for _, d := range []string{shared, results, bin, root} {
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
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(awsStub), 0o755); err != nil {
		t.Fatal(err)
	}

	script := "emit_progress() { :; }\n" + strings.NewReplacer(
		"/workspace/shared", shared,
		"/workspace/s3-auth", filepath.Join(dir, "no-s3-auth"),
		"/etc/pki/ca-trust/custom", filepath.Join(dir, "no-ca"),
		"/tekton/results", results,
	).Replace(pushArtifactS3Script)
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"S3_STUB_ROOT="+root,
		"S3_BUCKET=bucket",
		"S3_PREFIX="+prefix,
		"S3_ENDPOINT=",
		"S3_REGION=us-east-1",
		"S3_INSECURE=false",
		"ARTIFACT_FILE="+artifact,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("push_artifact_s3.sh failed: %v\n%s", err, out)
	}

	res := s3PushResult{objects: map[string]string{}}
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
	walk(shared, func(rel string, _ []byte) { res.shared = append(res.shared, rel) })
	sort.Strings(res.shared)
	url, err := os.ReadFile(filepath.Join(results, "S3_URL"))
	if err != nil {
		t.Fatal(err)
	}
	res.url = string(url)
	listing, err := os.ReadFile(filepath.Join(results, "S3_OBJECTS"))
	if err != nil {
		t.Fatal(err)
	}
	res.listing = string(listing)
	return res
}

func sha256Line(content, name string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

func objectLine(name, content string) string {
	sum := sha256.Sum256([]byte(content))
	return name + "\t" + hex.EncodeToString(sum[:]) + "\n"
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
		if want := objectLine("autosd-qemu.raw.xz", "disk"); res.listing != want {
			t.Errorf("S3_OBJECTS = %q, want %q", res.listing, want)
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
		if listing := objectLine("boot_a.simg.xz", "boot") +
			objectLine("system_a.simg.xz", "system"); res.listing != listing {
			t.Errorf("S3_OBJECTS = %q, want %q", res.listing, listing)
		}
		if len(res.shared) != 5 {
			t.Errorf("shared workspace changed: %v", res.shared)
		}
	})
}

// S3_OBJECTS must parse back to the uploaded objects whatever the key looks
// like, and must stay within Tekton's 4096-byte result limit.
func TestPushArtifactS3ObjectListing(t *testing.T) {
	t.Run("prefix with spaces", func(t *testing.T) {
		res := runPushArtifactS3(t, "my builds/b1", "disk image.raw.xz", map[string]string{
			"disk image.raw.xz": "disk",
		})
		if res.url != "s3://bucket/my builds/b1/disk image.raw.xz" {
			t.Errorf("S3_URL = %q", res.url)
		}
		if want := objectLine("disk image.raw.xz", "disk"); res.listing != want {
			t.Errorf("S3_OBJECTS = %q, want %q", res.listing, want)
		}
	})

	// sha256sum escapes such names and prefixes its output with "\".
	t.Run("backslash in file name", func(t *testing.T) {
		parts := "img.simg.tar.xz-parts/"
		res := runPushArtifactS3(t, "p", "img.simg.tar.xz", map[string]string{
			parts + `a\b.img`: "part",
		})
		if want := objectLine(`a\b.img`, "part"); res.listing != want {
			t.Errorf("S3_OBJECTS = %q, want %q", res.listing, want)
		}
	})

	t.Run("too many parts for the result limit", func(t *testing.T) {
		parts := "img.simg.tar.xz-parts/"
		files := map[string]string{}
		for i := range 40 {
			files[parts+fmt.Sprintf("partition_%02d_with_a_long_name.simg.xz", i)] = "x"
		}
		res := runPushArtifactS3(t, "ws/RideSX4/key.aboot", "img.simg.tar.xz", files)
		if len(res.objects) != 80 {
			t.Errorf("uploaded %d objects, want 80", len(res.objects))
		}
		if res.url != "s3://bucket/ws/RideSX4/key.aboot/" {
			t.Errorf("S3_URL = %q", res.url)
		}
		if res.listing != "" {
			t.Errorf("S3_OBJECTS should be empty past the size budget, got %d bytes", len(res.listing))
		}
	})

	// The budget is in bytes: these names fit by character count but not by
	// their UTF-8 size, and quotes double when JSON-escaped.
	t.Run("multi-byte and quoted names over the byte limit", func(t *testing.T) {
		parts := "img.simg.tar.xz-parts/"
		files := map[string]string{}
		for i := range 25 {
			files[parts+strings.Repeat("€", 26)+fmt.Sprintf(`"%02d"`, i)] = "x"
		}
		res := runPushArtifactS3(t, "p", "img.simg.tar.xz", files)
		if len(res.objects) != 50 {
			t.Errorf("uploaded %d objects, want 50", len(res.objects))
		}
		if res.listing != "" {
			t.Errorf("S3_OBJECTS should be empty past the size budget, got %d bytes", len(res.listing))
		}
	})

	t.Run("control character in file name", func(t *testing.T) {
		parts := "img.simg.tar.xz-parts/"
		res := runPushArtifactS3(t, "p", "img.simg.tar.xz", map[string]string{
			parts + "a\x01b.img": "part",
		})
		if res.listing != "" {
			t.Errorf("S3_OBJECTS = %q, want empty", res.listing)
		}
	})

	t.Run("listing under the budget", func(t *testing.T) {
		parts := "img.simg.tar.xz-parts/"
		files := map[string]string{}
		for i := range 20 {
			files[parts+fmt.Sprintf("partition_%02d.simg.xz", i)] = "x"
		}
		res := runPushArtifactS3(t, "ws/RideSX4/key.aboot", "img.simg.tar.xz", files)
		if n := strings.Count(res.listing, "\n"); n != 20 {
			t.Errorf("S3_OBJECTS has %d lines, want 20", n)
		}
		if size := len(res.url) + len(res.listing); size > 3072 {
			t.Errorf("results are %d bytes", size)
		}
	})
}
