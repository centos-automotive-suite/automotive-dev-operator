package buildcmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	common "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"gopkg.in/yaml.v3"
)

func TestPrepareManifestUploads_LocalPaths(t *testing.T) {
	for _, tt := range []struct {
		name      string
		key       string
		source    string
		absolute  bool
		qm        bool
		workspace bool
		files     []string
	}{
		{name: "file", key: "source_path", source: "../../files/app.conf", files: []string{"files/app.conf"}},
		{name: "glob", key: "source_glob", source: "../../files/*.conf", files: []string{"files/app.conf", "files/other.conf"}},
		{name: "QM file", key: "source_path", source: "../../files/app.conf", qm: true, files: []string{"files/app.conf"}},
		{name: "recursive QM glob", key: "source_glob", source: "../../files/**/*.conf", qm: true, files: []string{"files/app.conf", "files/nested/other.conf"}},
		{name: "workspace with local file", key: "source_path", source: "../../files/app.conf", workspace: true, files: []string{"files/app.conf"}},
		{name: "internal parent", key: "source_path", source: "../../files/unused/../app.conf", files: []string{"files/app.conf"}},
		{name: "manifest directory", key: "source_path", source: "files/app.conf", files: []string{"files/app.conf"}},
		{name: "absolute file", key: "source_path", source: "files/app.conf", absolute: true, files: []string{"files/app.conf"}},
		{name: "absolute glob", key: "source_glob", source: "files/*.conf", absolute: true, files: []string{"files/app.conf", "files/other.conf"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			manifestDir := filepath.Join(root, "manifests", "nested")
			if err := os.MkdirAll(manifestDir, 0o755); err != nil {
				t.Fatal(err)
			}
			fileRoot := root
			if tt.name == "manifest directory" {
				fileRoot = manifestDir
			}
			want := make(map[string]string, len(tt.files))
			for _, name := range tt.files {
				dest := name
				if tt.absolute {
					dest = strings.TrimPrefix(filepath.ToSlash(filepath.Join(fileRoot, name)), "/")
				}
				want[dest] = "contents of " + name
				writeUploadTestFile(t, filepath.Join(fileRoot, name), want[dest])
			}
			source := tt.source
			if tt.absolute {
				source = filepath.Join(fileRoot, source)
			}
			entry := map[string]any{"path": "/etc/configs", tt.key: source, "preserve_path": true}
			section := map[string]any{"content": map[string]any{"add_files": []any{entry}}}
			manifestData := section
			if tt.qm {
				manifestData = map[string]any{"qm": section}
			}
			manifestBytes, err := yaml.Marshal(manifestData)
			if err != nil {
				t.Fatal(err)
			}
			manifestPath := filepath.Join(manifestDir, "image.aib.yml")
			writeUploadTestFile(t, manifestPath, string(manifestBytes))
			h := NewHandler(Options{})
			if tt.workspace {
				h.opts.Build.Workspace = "test-workspace"
			}
			req := &buildcontract.BuildRequest{Manifest: string(manifestBytes)}
			refs, err := h.prepareManifestUploads(req, manifestPath)
			if err != nil {
				t.Fatal(err)
			}
			sharedDir := filepath.Join(root, "shared")
			got := make(map[string]string, len(refs))
			for _, ref := range refs {
				if !filepath.IsLocal(ref["dest"]) {
					t.Fatalf("upload destination escapes staging: %q", ref["dest"])
				}
				data, err := os.ReadFile(ref["source_path"])
				if err != nil {
					t.Fatalf("read upload source from outside manifest directory: %v", err)
				}
				got[ref["dest"]] = string(data)
				writeUploadTestFile(t, filepath.Join(sharedDir, ref["dest"]), string(data))
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("uploads = %v, want %v", got, want)
			}
			if strings.Contains(req.Manifest, "../") {
				t.Fatalf("parent path remains in manifest:\n%s", req.Manifest)
			}
			assertLocalManifestSource(t, req.Manifest, tt.key, tt.qm)
			original, err := os.ReadFile(manifestPath)
			if err != nil || string(original) != string(manifestBytes) {
				t.Fatalf("original manifest changed: %v", err)
			}

			t.Run("build script resolves uploaded files", func(t *testing.T) {
				configDir := filepath.Join(root, "config")
				workDir := filepath.Join(root, "manifest-work")
				if err := os.MkdirAll(workDir, 0o755); err != nil {
					t.Fatal(err)
				}
				writeUploadTestFile(t, filepath.Join(configDir, "image.aib.yml"), req.Manifest)
				script := strings.NewReplacer(
					"/manifest-work", workDir,
					"/tekton/results", filepath.Join(root, "results"),
				).Replace(tasks.FindManifestScript)
				findManifest := exec.Command("sh", "-c", script)
				findManifest.Env = append(os.Environ(), "MANIFEST_CONFIG_PATH="+configDir, "WORKSPACE_PATH="+sharedDir)
				if output, err := findManifest.CombinedOutput(); err != nil {
					t.Fatalf("find_manifest.sh: %v\n%s", err, output)
				}
				builtManifest, err := os.ReadFile(filepath.Join(workDir, "image.aib.yml"))
				if err != nil {
					t.Fatal(err)
				}
				// AIB resolves relative add_files paths against the manifest's
				// directory, where the uploads are staged.
				if string(builtManifest) != req.Manifest {
					t.Fatalf("find_manifest.sh changed the manifest:\n%s\nwant:\n%s", builtManifest, req.Manifest)
				}
				_, builtRefs, err := common.PrepareLocalFileUploads(string(builtManifest), workDir, false)
				if err != nil {
					t.Fatal(err)
				}
				built := make(map[string]string, len(builtRefs))
				for _, ref := range builtRefs {
					source := ref["source_path"]
					if !filepath.IsAbs(source) {
						source = filepath.Join(workDir, source)
					}
					name, err := filepath.Rel(workDir, source)
					if err != nil || !filepath.IsLocal(name) {
						t.Fatalf("build source escapes staging: %q (%v)", source, err)
					}
					data, err := os.ReadFile(source)
					if err != nil {
						t.Fatalf("build source missing: %v", err)
					}
					built[name] = string(data)
				}
				if !reflect.DeepEqual(built, want) {
					t.Fatalf("build files = %v, want %v", built, want)
				}
			})
		})
	}
}

func TestPrepareManifestUploads_PathCollisions(t *testing.T) {
	for _, sameFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("same file %v", sameFile), func(t *testing.T) {
			second := "files/app.conf"
			if sameFile {
				second = "../../files/./app.conf"
			}
			manifest := fmt.Sprintf("content:\n  add_files:\n    - path: /etc/one\n      source_path: ../../files/app.conf\n    - path: /etc/two\n      source_path: %s\n", second)
			h := NewHandler(Options{})
			req := &buildcontract.BuildRequest{Manifest: manifest}
			refs, err := h.prepareManifestUploads(req, filepath.Join(t.TempDir(), "image.aib.yml"))
			if sameFile && err != nil {
				t.Fatal(err)
			}
			if sameFile && len(refs) != 1 {
				t.Fatalf("expected one upload for duplicate references, got %d", len(refs))
			}
			if !sameFile && (err == nil || !strings.Contains(err.Error(), "same upload destination")) {
				t.Fatalf("expected collision error, got %v", err)
			}
		})
	}
}

func TestPrepareManifestUploads_PreservesNonLocalReferences(t *testing.T) {
	manifest := `# Preserve formatting when no paths need rewriting.
content:
  add_files:
    - path: /etc/workspace
      source_path: /workspace/src/app.conf
    - path: /etc/glob
      source_glob: /workspace/src/*.conf
    - path: /etc/note
      text: ../../literal
    - path: /etc/remote
      url: https://example.com/data
`
	h := &Handler{opts: Options{Build: &commandopts.Build{Workspace: "test-workspace"}}}
	req := &buildcontract.BuildRequest{Manifest: manifest}
	refs, err := h.prepareManifestUploads(req, "image.aib.yml")
	if err != nil {
		t.Fatal(err)
	}
	if req.Manifest != manifest || len(refs) != 0 {
		t.Fatalf("non-local references changed: manifest=%q refs=%v", req.Manifest, refs)
	}
}

// A --workspace build leaves /workspace add_files in the manifest for the
// controller to copy from the workspace pod, so caib never reads them itself.
func TestPrepareManifestUploads_LeavesWorkspaceFilesForHydrate(t *testing.T) {
	manifest := "content:\n  add_files:\n    - path: /etc/app.conf\n      source_path: /workspace/src/app.conf\n"
	h := &Handler{opts: Options{Build: &commandopts.Build{Workspace: "test-workspace"}}}
	req := &buildcontract.BuildRequest{Manifest: manifest}
	refs, err := h.prepareManifestUploads(req, "image.aib.yml")
	if err != nil {
		t.Fatal(err)
	}
	if req.Manifest != manifest || len(refs) != 0 {
		t.Fatalf("workspace files were not left for hydrate: manifest=%q refs=%v", req.Manifest, refs)
	}
}

func assertLocalManifestSource(t *testing.T, manifest, key string, qm bool) {
	t.Helper()
	var rewritten map[string]any
	if err := yaml.Unmarshal([]byte(manifest), &rewritten); err != nil {
		t.Fatal(err)
	}
	if qm {
		rewritten = rewritten["qm"].(map[string]any)
	}
	rewrittenFiles := rewritten["content"].(map[string]any)["add_files"].([]any)
	rewrittenSource := rewrittenFiles[0].(map[string]any)[key].(string)
	if !filepath.IsLocal(rewrittenSource) {
		t.Fatalf("manifest source does not point into staging: %q", rewrittenSource)
	}
}

func writeUploadTestFile(t *testing.T, name, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}
