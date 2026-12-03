package workspace

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

func TestNewWorkspaceCmdDerivesServerURL(t *testing.T) {
	origServer := os.Getenv("CAIB_SERVER")
	defer func() {
		if origServer != "" {
			_ = os.Setenv("CAIB_SERVER", origServer)
		} else {
			_ = os.Unsetenv("CAIB_SERVER")
		}
	}()

	t.Run("PersistentPreRunE populates serverURL from CAIB_SERVER env", func(t *testing.T) {
		_ = os.Setenv("CAIB_SERVER", "https://env-server.example.com")
		serverURL = ""

		outputFmt := "table"
		cmd := NewWorkspaceCmd(&outputFmt)

		if cmd.PersistentPreRunE == nil {
			t.Fatal("workspace command must have PersistentPreRunE set for server URL derivation")
		}

		if err := cmd.PersistentPreRunE(cmd, nil); err != nil {
			t.Fatalf("PersistentPreRunE returned error: %v", err)
		}

		if serverURL != "https://env-server.example.com" {
			t.Errorf("expected serverURL to be derived from CAIB_SERVER, got %q", serverURL)
		}
	})

	t.Run("PersistentPreRunE preserves explicit --server flag value", func(t *testing.T) {
		_ = os.Unsetenv("CAIB_SERVER")

		outputFmt := "table"
		cmd := NewWorkspaceCmd(&outputFmt)

		// Simulate --server flag being set after flag parsing
		serverURL = "https://explicit.example.com"

		if err := cmd.PersistentPreRunE(cmd, nil); err != nil {
			t.Fatalf("PersistentPreRunE returned error: %v", err)
		}

		if serverURL != "https://explicit.example.com" {
			t.Errorf("expected explicit server URL to be preserved, got %q", serverURL)
		}
	})
}

func TestRenderFormattedWorkspaceList(t *testing.T) {
	workspaces := []buildcontract.WorkspaceResponse{
		{Name: "ws-1", Arch: "amd64", Phase: "Running", Lease: "lease-abc", Age: "5m"},
		{Name: "ws-2", Arch: "arm64", Phase: "Stopped", Age: "1h"},
	}

	var gotErr error
	handleErr := func(err error) { gotErr = err }

	t.Run("json output contains all workspaces", func(t *testing.T) {
		gotErr = nil
		old := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w

		caibcommon.RenderFormatted("json", workspaces, nil, handleErr)

		_ = w.Close()
		os.Stdout = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if gotErr != nil {
			t.Fatalf("unexpected error: %v", gotErr)
		}

		var parsed []buildcontract.WorkspaceResponse
		if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse JSON output: %v\noutput: %s", err, buf.String())
		}
		if len(parsed) != 2 {
			t.Errorf("expected 2 workspaces, got %d", len(parsed))
		}
		if parsed[0].Name != "ws-1" {
			t.Errorf("expected first workspace name 'ws-1', got %q", parsed[0].Name)
		}
	})

	t.Run("yaml output contains all workspaces", func(t *testing.T) {
		gotErr = nil
		old := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w

		caibcommon.RenderFormatted("yaml", workspaces, nil, handleErr)

		_ = w.Close()
		os.Stdout = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if gotErr != nil {
			t.Fatalf("unexpected error: %v", gotErr)
		}

		var parsed []map[string]any
		if err := yaml.Unmarshal(buf.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse YAML output: %v\noutput: %s", err, buf.String())
		}
		if len(parsed) != 2 {
			t.Errorf("expected 2 workspaces, got %d", len(parsed))
		}
	})

	t.Run("empty list renders as empty JSON array", func(t *testing.T) {
		gotErr = nil
		empty := []buildcontract.WorkspaceResponse{}
		old := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w

		caibcommon.RenderFormatted("json", empty, func() error {
			return nil
		}, handleErr)

		_ = w.Close()
		os.Stdout = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if gotErr != nil {
			t.Fatalf("unexpected error: %v", gotErr)
		}

		trimmed := strings.TrimSpace(buf.String())
		if trimmed != "[]" {
			t.Errorf("expected empty JSON array '[]', got %q", trimmed)
		}
	})
}

func TestRenderFormattedWorkspaceShow(t *testing.T) {
	ws := &buildcontract.WorkspaceResponse{
		Name:             "test-ws",
		Arch:             "amd64",
		Phase:            "Failed",
		Reason:           "ContainerConfigurationError",
		Message:          "container toolchain: CreateContainerConfigError: invalid configuration",
		PodName:          "test-ws-pod",
		Lease:            "lease-123",
		Age:              "10m",
		AutoPauseTimeout: "30m",
		LastActivity:     "2m ago",
	}

	var gotErr error
	handleErr := func(err error) { gotErr = err }

	t.Run("json output contains all fields", func(t *testing.T) {
		gotErr = nil
		old := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w

		caibcommon.RenderFormatted("json", ws, nil, handleErr)

		_ = w.Close()
		os.Stdout = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if gotErr != nil {
			t.Fatalf("unexpected error: %v", gotErr)
		}

		var parsed map[string]any
		if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
			t.Fatalf("failed to parse JSON: %v\noutput: %s", err, buf.String())
		}
		if parsed["name"] != "test-ws" {
			t.Errorf("expected name 'test-ws', got %q", parsed["name"])
		}
		if parsed["architecture"] != "amd64" {
			t.Errorf("expected architecture 'amd64', got %q", parsed["architecture"])
		}
		if parsed["lease"] != "lease-123" {
			t.Errorf("expected lease 'lease-123', got %q", parsed["lease"])
		}
		if parsed["reason"] != ws.Reason {
			t.Errorf("expected reason %q, got %q", ws.Reason, parsed["reason"])
		}
		if parsed["message"] != ws.Message {
			t.Errorf("expected message %q, got %q", ws.Message, parsed["message"])
		}
	})
}

func TestPrintWorkspaceList(t *testing.T) {
	workspaces := []buildcontract.WorkspaceResponse{
		{Name: "ws-1", Arch: "amd64", Phase: "Running", Lease: "lease-abc", Age: "5m"},
		{Name: "ws-2", Arch: "arm64", Phase: "Stopped", Age: "1h"},
	}

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := printWorkspaceList(workspaces)

	_ = w.Close()
	os.Stdout = old

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "NAME") || !strings.Contains(output, "ARCH") {
		t.Error("expected table header with NAME and ARCH columns")
	}
	if !strings.Contains(output, "ws-1") {
		t.Error("expected ws-1 in output")
	}
	if !strings.Contains(output, "ws-2") {
		t.Error("expected ws-2 in output")
	}
	// ws-2 has no lease, should show "-"
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected at least 3 lines (header + 2 rows), got %d", len(lines))
	}
	if !strings.Contains(lines[2], "-") {
		t.Error("expected '-' placeholder for empty lease in ws-2 row")
	}
}

func TestPrintWorkspaceDetails(t *testing.T) {
	ws := &buildcontract.WorkspaceResponse{
		Name:             "test-ws",
		Arch:             "amd64",
		Phase:            "Failed",
		Reason:           "ContainerConfigurationError",
		Message:          "container toolchain: CreateContainerConfigError: invalid configuration",
		PodName:          "test-ws-pod",
		AutoPauseTimeout: "30m",
	}

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := printWorkspaceDetails(ws)

	_ = w.Close()
	os.Stdout = old

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "Name:         test-ws") {
		t.Error("expected Name field in output")
	}
	if !strings.Contains(output, "Architecture: amd64") {
		t.Error("expected Architecture field in output")
	}
	if !strings.Contains(output, "Reason:       ContainerConfigurationError") {
		t.Error("expected Reason field in output")
	}
	if !strings.Contains(output, "Message:      container toolchain: CreateContainerConfigError: invalid configuration") {
		t.Error("expected failure message in output")
	}
	if !strings.Contains(output, "Auto-pause:   30m") {
		t.Error("expected Auto-pause field in output")
	}
	// Lease and Age are empty, should not appear
	if strings.Contains(output, "Lease:") {
		t.Error("empty Lease should not appear in output")
	}
	if strings.Contains(output, "Age:") {
		t.Error("empty Age should not appear in output")
	}
}

func TestWorkspaceFailureError(t *testing.T) {
	t.Run("container exit carries support details", func(t *testing.T) {
		err := workspaceFailureError("test-ws", &buildcontract.WorkspaceResponse{
			Reason:  "ContainerExited",
			Message: "container toolchain: OOMKilled",
		})
		formatted := caibcommon.FormatError(err)
		if !strings.Contains(formatted, "contact your service administrator with this status") {
			t.Fatalf("expected administrator guidance, got %q", formatted)
		}
		if strings.Contains(formatted, "workspace logs") {
			t.Fatalf("unexpected nonexistent logs command in %q", formatted)
		}
	})

	t.Run("service failure carries support details", func(t *testing.T) {
		err := workspaceFailureError("test-ws", &buildcontract.WorkspaceResponse{
			Reason:  "ContainerConfigurationError",
			Message: "container toolchain: CreateContainerConfigError: secret not found",
		})
		formatted := caibcommon.FormatError(err)
		if !strings.Contains(formatted, "contact your service administrator with this status") {
			t.Fatalf("expected administrator guidance, got %q", formatted)
		}
		if !strings.Contains(formatted, "CreateContainerConfigError: secret not found") {
			t.Fatalf("expected support detail, got %q", formatted)
		}
	})
}

func TestWorkspaceStatusError(t *testing.T) {
	tests := []struct {
		name   string
		reason automotivev1alpha1.WorkspaceStatusReason
		want   string
	}{
		{
			name:   "image pulling",
			reason: automotivev1alpha1.WorkspaceReasonImagePulling,
			want:   "Fix:   verify the workspace image name and registry access",
		},
		{
			name:   "scheduling",
			reason: automotivev1alpha1.WorkspaceReasonScheduling,
			want:   "Fix:   contact your service administrator to check cluster capacity for the requested architecture",
		},
		{
			name:   "container restarting",
			reason: automotivev1alpha1.WorkspaceReasonContainerRestarting,
			want:   "contact your service administrator with this status",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formatted := caibcommon.FormatError(workspaceStatusError(fmt.Errorf("workspace unavailable"), string(tt.reason)))
			if !strings.Contains(formatted, tt.want) {
				t.Fatalf("expected %q, got %q", tt.want, formatted)
			}
			if strings.Contains(formatted, "workspace logs") {
				t.Fatalf("unexpected nonexistent logs command in %q", formatted)
			}
		})
	}
}

func TestUploadProgressQuietMode(t *testing.T) {
	t.Run("render suppressed in quiet mode", func(t *testing.T) {
		clilog.SetQuiet(true)
		defer clilog.SetQuiet(false)

		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w

		pr := &uploadProgress{
			total: 100,
			sent:  50,
			isTTY: false,
		}
		pr.render(50)

		_ = w.Close()
		os.Stderr = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if buf.Len() > 0 {
			t.Errorf("expected no output in quiet mode, got: %s", buf.String())
		}
	})

	t.Run("render writes to stderr in non-quiet mode", func(t *testing.T) {
		clilog.SetQuiet(false)

		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w

		pr := &uploadProgress{
			total: 100,
			sent:  25,
			isTTY: false,
		}
		pr.render(25)

		_ = w.Close()
		os.Stderr = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if buf.Len() == 0 {
			t.Error("expected output at 25% boundary on non-TTY stderr")
		}
		if !strings.Contains(buf.String(), "Upload:") {
			t.Errorf("expected 'Upload:' in progress output, got: %s", buf.String())
		}
	})

	t.Run("non-TTY render skips non-boundary percentages", func(t *testing.T) {
		clilog.SetQuiet(false)

		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w

		pr := &uploadProgress{
			total: 100,
			sent:  33,
			isTTY: false,
		}
		pr.render(33)

		_ = w.Close()
		os.Stderr = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if buf.Len() > 0 {
			t.Errorf("expected no output at 33%% (only prints at 25%% intervals and 100%%), got: %s", buf.String())
		}
	})

	t.Run("finish suppressed in quiet mode", func(t *testing.T) {
		clilog.SetQuiet(true)
		defer clilog.SetQuiet(false)

		old := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w

		pr := &uploadProgress{
			total: 100,
			isTTY: true,
		}
		pr.finish()

		_ = w.Close()
		os.Stderr = old

		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)

		if buf.Len() > 0 {
			t.Errorf("expected no output from finish() in quiet mode, got: %s", buf.String())
		}
	})
}

// initTestGitRepo creates a temporary git repo with committed, untracked, and
// gitignored files, returning the repo directory path.
func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@test",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@test",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v failed: %v\n%s", args, err, out)
		}
	}

	run("git", "init")
	run("git", "checkout", "-b", "main")

	// committed file
	if err := os.WriteFile(filepath.Join(dir, "tracked.txt"), []byte("tracked"), 0644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "tracked.txt")
	run("git", "commit", "-m", "initial")

	// untracked file (not git-added, not in .gitignore)
	if err := os.WriteFile(filepath.Join(dir, "untracked.rpm"), []byte("rpm-data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file with spaces.txt"), []byte("spaces"), 0644); err != nil {
		t.Fatal(err)
	}

	// gitignored file
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("ignored.log\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.log"), []byte("log"), 0644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", ".gitignore")
	run("git", "commit", "-m", "add gitignore")

	return dir
}

func TestGitListFiles(t *testing.T) {
	dir := initTestGitRepo(t)

	t.Run("default mode includes untracked non-ignored files", func(t *testing.T) {
		files, err := gitListFiles(dir, false)
		if err != nil {
			t.Fatalf("gitListFiles failed: %v", err)
		}
		sort.Strings(files)

		hasTracked := false
		hasUntracked := false
		hasIgnored := false
		hasSpaced := false
		for _, f := range files {
			switch f {
			case "tracked.txt":
				hasTracked = true
			case "untracked.rpm":
				hasUntracked = true
			case "ignored.log":
				hasIgnored = true
			case "file with spaces.txt":
				hasSpaced = true
			}
		}

		if !hasTracked {
			t.Error("expected tracked.txt in file list")
		}
		if !hasUntracked {
			t.Error("expected untracked.rpm in file list (untracked but not ignored)")
		}
		if !hasSpaced {
			t.Error("expected 'file with spaces.txt' in file list")
		}
		if hasIgnored {
			t.Error("ignored.log should be excluded by .gitignore")
		}
	})

	t.Run("tracked-only mode excludes untracked files", func(t *testing.T) {
		files, err := gitListFiles(dir, true)
		if err != nil {
			t.Fatalf("gitListFiles failed: %v", err)
		}

		hasTracked := false
		hasUntracked := false
		for _, f := range files {
			switch f {
			case "tracked.txt":
				hasTracked = true
			case "untracked.rpm":
				hasUntracked = true
			}
		}

		if !hasTracked {
			t.Error("expected tracked.txt in file list")
		}
		if hasUntracked {
			t.Error("untracked.rpm should be excluded in tracked-only mode")
		}
	})
}

func TestComputeManifestWarnsOnSkippedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	manifest := computeManifest(dir, []string{"good.txt", "nonexistent.txt"})

	_ = w.Close()
	os.Stderr = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)

	if _, ok := manifest["good.txt"]; !ok {
		t.Error("expected good.txt in manifest")
	}
	if _, ok := manifest["nonexistent.txt"]; ok {
		t.Error("nonexistent.txt should not be in manifest")
	}
	if !strings.Contains(buf.String(), "Warning: skipping nonexistent.txt") {
		t.Errorf("expected warning for nonexistent file, got: %s", buf.String())
	}
}

// The manifest holds each file's version, which a plan compares without
// reading the file, so making one reads none either.
func TestComputeManifestDoesNotReadFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	want, err := buildcontract.SyncFileVersion(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := computeManifest(dir, []string{"secret"})["secret"]; got != want {
		t.Errorf("manifest has %q, want the version %q", got, want)
	}
}

func TestNewSyncCmdHasDeleteFlag(t *testing.T) {
	cmd := newSyncCmd()

	f := cmd.Flags().Lookup("delete")
	if f == nil {
		t.Fatal("expected --delete flag on sync command")
	}
	if f.DefValue != "false" {
		t.Errorf("expected --delete default to be false, got %q", f.DefValue)
	}

	gt := cmd.Flags().Lookup("git-tracked-only")
	if gt == nil {
		t.Fatal("expected --git-tracked-only flag on sync command")
	}
}

func TestSyncPlanRequestIncludeDeleted(t *testing.T) {
	manifest := map[string]string{"a.go": "abc123"}

	t.Run("IncludeDeleted false by default", func(t *testing.T) {
		req := buildcontract.SyncPlanRequest{Files: manifest}
		if req.IncludeDeleted {
			t.Error("expected IncludeDeleted to be false by default")
		}
	})

	t.Run("IncludeDeleted true when set", func(t *testing.T) {
		req := buildcontract.SyncPlanRequest{Files: manifest, IncludeDeleted: true}
		if !req.IncludeDeleted {
			t.Error("expected IncludeDeleted to be true")
		}
	})
}

func TestSyncPlanResponseDeletedField(t *testing.T) {
	t.Run("Deleted field present in response", func(t *testing.T) {
		resp := buildcontract.SyncPlanResponse{
			Changed:   []string{"new.go"},
			Unchanged: 2,
			Deleted:   []string{"old.go", "removed.go"},
		}
		if len(resp.Deleted) != 2 {
			t.Errorf("expected 2 deleted files, got %d", len(resp.Deleted))
		}
		if resp.Deleted[0] != "old.go" {
			t.Errorf("expected first deleted file 'old.go', got %q", resp.Deleted[0])
		}
	})

	t.Run("Deleted field nil when omitted", func(t *testing.T) {
		resp := buildcontract.SyncPlanResponse{
			Changed:   []string{"a.go"},
			Unchanged: 1,
		}
		if resp.Deleted != nil {
			t.Errorf("expected Deleted to be nil when not set, got %v", resp.Deleted)
		}
	})
}

func TestSyncPlanRequestJSONIncludeDeleted(t *testing.T) {
	t.Run("IncludeDeleted omitted when false", func(t *testing.T) {
		req := buildcontract.SyncPlanRequest{
			Files: map[string]string{"a.go": "hash1"},
		}
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal failed: %v", err)
		}
		if strings.Contains(string(data), "includeDeleted") {
			t.Error("expected includeDeleted to be omitted from JSON when false")
		}
	})

	t.Run("IncludeDeleted present when true", func(t *testing.T) {
		req := buildcontract.SyncPlanRequest{
			Files:          map[string]string{"a.go": "hash1"},
			IncludeDeleted: true,
		}
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal failed: %v", err)
		}
		if !strings.Contains(string(data), `"includeDeleted":true`) {
			t.Errorf("expected includeDeleted:true in JSON, got: %s", string(data))
		}
	})
}

func TestTarTrackedFilesWarnsOnMissingFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "exists.txt"), []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	var buf bytes.Buffer
	err := tarTrackedFiles(dir, []string{"exists.txt", "gone.txt"}, &buf, io.Discard)

	_ = w.Close()
	os.Stderr = old

	if err != nil {
		t.Fatalf("tarTrackedFiles failed: %v", err)
	}
	if buf.Len() == 0 {
		t.Error("expected tar archive to contain data")
	}

	var stderrBuf bytes.Buffer
	_, _ = stderrBuf.ReadFrom(r)
	if !strings.Contains(stderrBuf.String(), "Warning: skipping gone.txt") {
		t.Errorf("expected warning for missing file, got: %s", stderrBuf.String())
	}
}

// A plan compares modification times to the nanosecond, and the workspace
// takes them from the archive, so the archive must carry them whole.
func TestTarTrackedFilesKeepsExactModificationTimes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(path, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2020, 1, 2, 3, 4, 5, 123456789, time.UTC)
	if err := os.Chtimes(path, time.Time{}, at); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := tarTrackedFiles(dir, []string{"a.txt"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	hdr, err := tar.NewReader(&buf).Next()
	if err != nil {
		t.Fatal(err)
	}
	if !hdr.ModTime.Equal(at) {
		t.Errorf("archived mtime = %v, want %v", hdr.ModTime, at)
	}
}

// readStream returns the files in an upload's archive, a symlink as
// "-> target".
func readStream(t *testing.T, stream io.Reader) map[string]string {
	t.Helper()
	zr, err := zstd.NewReader(stream)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	files := map[string]string{}
	reader := tar.NewReader(zr)
	for {
		hdr, err := reader.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeSymlink {
			files[hdr.Name] = "-> " + hdr.Linkname
			continue
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = string(data)
	}
}

// The archive is written from disk as the upload reads it, so a large one
// costs no memory, and progress counts the files' bytes as they go.
func TestStreamArchiveWritesTheFilesAsTheUploadReads(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"a.txt": "alpha", "dir/b.txt": "beta"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var progress bytes.Buffer
	stream := streamArchive(dir, []string{"a.txt", "dir/b.txt", "link"}, &progress)
	files := readStream(t, stream)
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"a.txt": "alpha", "dir/b.txt": "beta", "link": "-> a.txt"}; !maps.Equal(files, want) {
		t.Errorf("archive = %q, want %q", files, want)
	}
	if progress.Len() != len("alpha")+len("beta") {
		t.Errorf("progress counted %d bytes, want the files' 9", progress.Len())
	}
}

// A file that can't be read fails the stream, so the workspace never takes a
// cut archive for a whole one.
func TestStreamArchiveFailsWhenAFileCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	stream := streamArchive(dir, []string{"secret"}, io.Discard)
	defer func() { _ = stream.Close() }()
	if _, err := io.ReadAll(stream); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Errorf("err = %v, want the failure to read secret", err)
	}
}

// An upload that ends early, as when the workspace rejects it, stops the
// writing.
func TestStreamArchiveStopsWhenClosed(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 4<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	stream := streamArchive(dir, []string{"big"}, io.Discard)
	if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- stream.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the stream did not stop the writing")
	}
}

func TestAbortDeleteIfUnreadable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unread.txt"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}

	manifest := map[string]string{"ok.txt": "abc"}
	files := []string{"ok.txt", "unread.txt", "gone.txt"}
	if err := abortDeleteIfUnreadable(dir, files, manifest); err == nil {
		t.Fatal("expected error when an unhashed local file still exists")
	}

	if err := os.Remove(filepath.Join(dir, "unread.txt")); err != nil {
		t.Fatal(err)
	}
	if err := abortDeleteIfUnreadable(dir, files, manifest); err != nil {
		t.Fatalf("IsNotExist should be allowed for --delete: %v", err)
	}

	// A path git still lists that is now a directory, or under one that is
	// now a file, no longer exists as a file either: --delete must clear the
	// workspace's copy so the upload can replace it.
	if err := os.Mkdir(filepath.Join(dir, "now-a-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "now-a-file"), []byte("file"), 0644); err != nil {
		t.Fatal(err)
	}
	changed := []string{"ok.txt", "now-a-dir", "now-a-file/old.c"}
	if err := abortDeleteIfUnreadable(dir, changed, manifest); err != nil {
		t.Fatalf("a path that changed between file and directory should be allowed for --delete: %v", err)
	}
}

func TestFilterDeletedMissingLocal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ignored.log"), []byte("log"), 0644); err != nil {
		t.Fatal(err)
	}
	// A workspace file where the client now has a directory, and one under a
	// directory the client has replaced with a file, no longer exist locally.
	if err := os.Mkdir(filepath.Join(dir, "now-a-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "now-a-file"), []byte("file"), 0644); err != nil {
		t.Fatal(err)
	}

	got := filterDeletedMissingLocal(dir, []string{"ignored.log", "stale.c", "now-a-dir", "now-a-file/old.c", "also-gone.h"})
	want := []string{"stale.c", "now-a-dir", "now-a-file/old.c", "also-gone.h"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestSyncPlanResponseEchoesIncludeDeleted(t *testing.T) {
	resp := buildcontract.SyncPlanResponse{IncludeDeleted: true}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"includeDeleted":true`) {
		t.Errorf("expected includeDeleted echo in JSON, got %s", data)
	}

	var decoded buildcontract.SyncPlanResponse
	if err := json.Unmarshal([]byte(`{"changed":[],"unchanged":0}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.IncludeDeleted {
		t.Error("old server response must not look like it supports --delete")
	}
}

// With --delete, stale files go with the upload, in one request, so an
// upload the workspace rejects deletes nothing.
func TestSyncWithDeleteSendsStaleFilesWithTheUpload(t *testing.T) {
	dir := initTestGitRepo(t)
	if err := os.MkdirAll(filepath.Join(dir, "foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "foo/bar"), []byte("bar"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls, req, uploaded := syncWithDelete(t, dir, `{"changed":["foo/bar"],"unchanged":0,"deleted":["foo"],"includeDeleted":true}`)
	if want := []string{"/v1/workspaces/dev/sync/plan", "/v1/workspaces/dev/sync"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
	if !slices.Equal(req.Delete, []string{"foo"}) {
		t.Errorf("deletes = %q, want foo, which is now a directory", req.Delete)
	}
	if want := map[string]string{"foo/bar": "bar"}; !maps.Equal(uploaded, want) {
		t.Errorf("uploaded = %q, want %q", uploaded, want)
	}
}

// A sync that only deletes sends its deletes with an empty archive.
func TestSyncThatOnlyDeletesSendsAnEmptyArchive(t *testing.T) {
	dir := initTestGitRepo(t)
	calls, req, uploaded := syncWithDelete(t, dir, `{"changed":[],"unchanged":1,"deleted":["stale"],"includeDeleted":true}`)
	if want := []string{"/v1/workspaces/dev/sync/plan", "/v1/workspaces/dev/sync"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
	if !slices.Equal(req.Delete, []string{"stale"}) || len(uploaded) != 0 {
		t.Errorf("deletes = %q, uploaded = %q; want stale deleted and nothing uploaded", req.Delete, uploaded)
	}
}

// syncWithDelete runs caib workspace sync --delete on dir against a server
// that answers the plan with plan, and returns the paths called, and the
// upload's request and files.
func syncWithDelete(t *testing.T, dir, plan string) ([]string, buildcontract.SyncUploadRequest, map[string]string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	var req buildcontract.SyncUploadRequest
	uploaded := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/workspaces/dev/sync/plan" {
			_, _ = io.WriteString(w, plan)
			return
		}
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&req); err != nil {
			t.Errorf("the upload doesn't start with its request: %v", err)
		}
		archive, err := zstd.NewReader(io.MultiReader(decoder.Buffered(), r.Body))
		if err != nil {
			t.Error(err)
			return
		}
		defer archive.Close()
		reader := tar.NewReader(archive)
		for {
			hdr, err := reader.Next()
			if err != nil {
				if err != io.EOF {
					t.Errorf("reading the upload: %v", err)
				}
				break
			}
			data, _ := io.ReadAll(reader)
			uploaded[hdr.Name] = string(data)
		}
		_, _ = io.WriteString(w, `{"files":1,"deleted":1}`)
	}))
	defer server.Close()
	oldServer, oldToken, oldDelete, oldTracked := serverURL, authToken, syncDelete, gitTrackedOnly
	t.Cleanup(func() { serverURL, authToken, syncDelete, gitTrackedOnly = oldServer, oldToken, oldDelete, oldTracked })
	serverURL, authToken, syncDelete, gitTrackedOnly = server.URL, "token", true, false

	runSync(nil, []string{"dev", dir})

	mu.Lock()
	defer mu.Unlock()
	return calls, req, uploaded
}
