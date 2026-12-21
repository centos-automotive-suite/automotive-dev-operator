package buildcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/spf13/cobra"
)

func TestResolveArchitecture(t *testing.T) {
	tests := map[string]string{
		"amd64":   "amd64",
		"x86_64":  "amd64",
		"arm64":   "arm64",
		"aarch64": "arm64",
	}
	for input, want := range tests {
		got, err := resolveArchitecture(input)
		if err != nil || got != want {
			t.Fatalf("resolveArchitecture(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := resolveArchitecture("ppc64le"); err == nil {
		t.Fatal("expected unsupported architecture to fail")
	}
}

func TestDefaultLockfilePath(t *testing.T) {
	got := defaultLockfilePath(filepath.Join("tmp", "image.aib.yml"))
	want := filepath.Join("tmp", "image.aib.lock")
	if got != want {
		t.Fatalf("defaultLockfilePath() = %q, want %q", got, want)
	}
}

func TestResolveTimeoutUsesCommandDefaultUnlessChanged(t *testing.T) {
	timeout := 120
	cmd := &cobra.Command{}
	cmd.Flags().IntVar(&timeout, "timeout", defaultResolveTimeoutMinutes, "")
	// Other commands share and overwrite this pointer during registration.
	timeout = 120
	if got := resolveTimeoutMinutes(cmd, timeout); got != defaultResolveTimeoutMinutes {
		t.Fatalf("resolve timeout = %d, want %d", got, defaultResolveTimeoutMinutes)
	}
	if err := cmd.Flags().Set("timeout", "7"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTimeoutMinutes(cmd, timeout); got != 7 {
		t.Fatalf("explicit resolve timeout = %d, want 7", got)
	}
}

func TestResolveOperationBuildName(t *testing.T) {
	for _, tc := range []struct {
		name, configured, want string
	}{
		{name: "default", want: "example-resolve"},
		{name: "explicit", configured: "custom", want: "custom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := newTestOpts()
			opts.Build.Name = tc.configured
			if err := NewHandler(opts).resolveOperationBuildName("example.aib.yml"); err != nil {
				t.Fatal(err)
			}
			if opts.Build.Name != tc.want {
				t.Fatalf("resolve name = %q, want %q", opts.Build.Name, tc.want)
			}
		})
	}
	t.Run("default name exceeds limit after suffix", func(t *testing.T) {
		opts := newTestOpts()
		opts.Build.Name = ""
		manifest := strings.Repeat("a", 57) + ".aib.yml"
		if err := NewHandler(opts).resolveOperationBuildName(manifest); err == nil {
			t.Fatal("expected generated resolve name to be rejected")
		}
	})
}

func TestResolveSubmitsClusterOperation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		polls        int
		want         string
		explicitArch bool
	}{
		{"normal", 0, 1, "repository unavailable", false},
		{"transient", http.StatusServiceUnavailable, 2, "repository unavailable", false},
		{"unauthorized", http.StatusUnauthorized, 1, "401", false},
		{"explicit architecture", 0, 1, "repository unavailable", true},
		{"delayed token", 0, 2, "download resolved lockfile", false},
		{"token timeout", 0, 1, "context deadline exceeded", false},
		{"stalled request", 0, 2, "repository unavailable", false},
		{"stalled overall timeout", 0, 1, "context deadline exceeded", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", "") // Resolution must not require a local container runtime.
			manifest := filepath.Join(t.TempDir(), "example.aib.yml")
			if err := os.WriteFile(manifest, []byte("name: example\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wantArch := "arm64"
			if tc.explicitArch {
				wantArch = "amd64"
			}
			submitted := false
			polls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/v1/config" {
					if err := json.NewEncoder(w).Encode(buildcontract.OperatorConfigResponse{TargetDefaults: map[string]buildcontract.TargetDefaults{"qemu": {Architecture: "arm64", ExtraArgs: []string{"--define", "target_default=true"}}}}); err != nil {
						t.Error(err)
					}
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == "/v1/builds" {
					assertResolveRequest(t, r, wantArch)
					submitted = true
					w.WriteHeader(http.StatusAccepted)
					if _, err := fmt.Fprint(w, `{"name":"resolve-test","phase":"Pending"}`); err != nil {
						t.Error(err)
					}
					return
				}
				polls++
				if strings.HasPrefix(tc.name, "stalled") && polls == 1 {
					<-r.Context().Done()
					return
				}
				if tc.name == "delayed token" || tc.name == "token timeout" {
					token := ""
					if tc.name == "delayed token" && polls > 1 {
						token = "registry-token"
					}
					if err := json.NewEncoder(w).Encode(buildcontract.BuildResponse{Name: "resolve-test", Phase: "Completed", LockfileArtifact: "registry.example/lock:latest", RegistryToken: token}); err != nil {
						t.Error(err)
					}
					return
				}
				if polls == 1 && tc.status != 0 {
					w.WriteHeader(tc.status)
					return
				}
				if _, err := fmt.Fprint(w, `{"name":"resolve-test","phase":"Failed","message":"repository unavailable"}`); err != nil {
					t.Error(err)
				}
			}))
			defer srv.Close()
			opts := newTestOpts()
			opts.Connection.ServerURL = srv.URL
			opts.Connection.AuthToken = "test-token"
			opts.Build.Architecture = "amd64"
			opts.Build.Distro = "autosd"
			opts.Build.Target = "qemu"
			opts.Build.Name = "resolve-test"
			opts.Build.AutomotiveImageBuilder = "quay.io/example/aib:latest"
			opts.Build.Mode = "package"
			opts.Output.Timeout = 1
			opts.Build.TTL = "0"
			opts.Build.DefineFiles = []string{}
			opts.Build.CustomDefs = []string{}
			opts.Build.AIBExtraArgs = []string{"--define", "user=true"}
			cmd := &cobra.Command{}
			cmd.Flags().StringVar(&opts.Build.Architecture, "arch", "amd64", "")
			if tc.explicitArch {
				if err := cmd.Flags().Set("arch", "amd64"); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			if strings.HasSuffix(tc.name, "timeout") {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			err := NewHandler(opts).resolveLockfile(ctx, cmd, manifest)
			if strings.HasSuffix(tc.name, "timeout") && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected deadline error, got %v", err)
			}
			if !submitted || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("submitted=%v, err=%v", submitted, err)
			}
			if polls != tc.polls {
				t.Fatalf("polls=%d, want %d", polls, tc.polls)
			}

		})
	}
}

func TestDownloadResolvedLockfilePreservesExistingOutput(t *testing.T) {
	for _, content := range []string{`{"version":1}`, `{"version":2}`, "", "not json"} {
		t.Run(content, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "image.aib.lock")
			if err := os.WriteFile(output, []byte("existing"), 0600); err != nil {
				t.Fatal(err)
			}
			pull := func(ctx context.Context, ref, dest, user, token string, insecure bool, auth ...string) error {
				if ref != "registry/lock@sha256:abc" || user != "serviceaccount" || token != "token" {
					t.Fatal("download credentials or reference lost")
				}
				return os.WriteFile(dest, []byte(content), 0600)
			}
			err := downloadResolvedLockfile(context.Background(), "registry/lock@sha256:abc", "token", output, false, pull)
			valid := content == `{"version":1}`
			if (err == nil) != valid {
				t.Fatalf("unexpected validation result: %v", err)
			}
			got, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			want := "existing"
			if valid {
				want = content
			}
			if string(got) != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}

func assertResolveRequest(t *testing.T, r *http.Request, wantArch string) {
	t.Helper()
	var req buildcontract.BuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		t.Error(err)
	}
	if !req.ResolveOnly || !req.UseInternalRegistry || req.Mode != buildcontract.ModePackage || string(req.Architecture) != wantArch || req.Manifest != "name: example\n" {
		t.Errorf("unexpected resolution request: %+v", req)
	}
	if !reflect.DeepEqual(req.AIBExtraArgs, []string{"--define", "target_default=true", "--define", "user=true"}) {
		t.Errorf("unexpected args: %v", req.AIBExtraArgs)
	}
}

func TestResolveOCIRepository(t *testing.T) {
	previousPin, previousPull := pinOCIRepoImageFn, pullResolvedLockfileFn
	t.Cleanup(func() { pinOCIRepoImageFn, pullResolvedLockfileFn = previousPin, previousPull })
	const ref = "quay.io/org/rpms:v1"
	pinned := ref + "@sha256:" + strings.Repeat("b", 64)
	pinOCIRepoImageFn = func(_ context.Context, image, authFile, _ string) (string, error) {
		if image != ref || authFile != "auth.json" {
			t.Fatalf("pin args = %q %q", image, authFile)
		}
		return pinned, nil
	}
	pullResolvedLockfileFn = func(_ context.Context, _, dest, _, _ string, _ bool, _ ...string) error {
		return os.WriteFile(dest, []byte(`{"version":1}`), 0600)
	}
	for _, tc := range []struct {
		name      string
		extra     []string
		local     string
		lockDir   string
		quote     string
		phase     string
		wantLocal bool
		wantFlag  string
	}{
		{name: "local repo", local: ref, phase: "Completed", wantLocal: true, wantFlag: "--local-repo " + pinned},
		{name: "extra repo, path with a space", extra: []string{"oci:" + ref}, lockDir: "my project", quote: "'", phase: "Completed", wantFlag: "--extra-repo oci:" + pinned},
		{name: "failed resolution", local: ref, phase: "Failed", wantLocal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A relative output path keeps the printed hint independent of
			// where the temporary directory lives.
			dir := t.TempDir()
			t.Chdir(dir)
			manifest := filepath.Join(dir, "example.aib.yml")
			lockfile := filepath.Join(tc.lockDir, "example.aib.lock")
			if err := os.WriteFile(manifest, []byte("name: example\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var got buildcontract.BuildRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/v1/config":
					_, _ = fmt.Fprint(w, `{}`)
				case r.Method == http.MethodPost && r.URL.Path == "/v1/builds":
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					w.WriteHeader(http.StatusAccepted)
					_, _ = fmt.Fprint(w, `{"name":"resolve-test","phase":"Pending"}`)
				default:
					if err := json.NewEncoder(w).Encode(buildcontract.BuildResponse{Name: "resolve-test", Phase: tc.phase, Message: "stop", LockfileArtifact: "registry.example/lock@sha256:abc", RegistryToken: "token"}); err != nil {
						t.Error(err)
					}
				}
			}))
			defer srv.Close()
			opts := newTestOpts()
			opts.Connection.ServerURL = srv.URL
			opts.Connection.AuthToken = "test-token"
			opts.Build.Architecture = "arm64"
			opts.Build.Distro = "autosd"
			opts.Build.Target = "qemu"
			opts.Build.Name = "resolve-test"
			opts.Output.Timeout = 1
			opts.Output.Dir = lockfile
			opts.Build.DefineFiles = []string{}
			opts.Build.CustomDefs = []string{}
			opts.Build.ExtraRepos = tc.extra
			opts.Build.LocalRepo = tc.local
			opts.Registry.AuthFile = "auth.json"
			var err error
			out := captureStdout(t, func() {
				err = NewHandler(opts).resolveLockfile(context.Background(), &cobra.Command{}, manifest)
			})
			if !got.ResolveOnly || !reflect.DeepEqual(got.OCIRepoImages, []string{pinned}) || got.LocalRepo != tc.wantLocal {
				t.Fatalf("resolution request lost the OCI repository: images=%v local=%v", got.OCIRepoImages, got.LocalRepo)
			}
			if tc.wantFlag == "" {
				if err == nil || !strings.Contains(err.Error(), "stop") {
					t.Fatalf("err = %v", err)
				}
				if strings.Contains(strings.ToLower(out), "build with") {
					t.Fatalf("failed resolution printed build flags:\n%s", out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			written := strings.Index(out, "Lockfile written to")
			if written < 0 || strings.Index(out, "Build with --lockfile "+tc.quote+lockfile+tc.quote+" "+tc.wantFlag) < written {
				t.Fatalf("build flags not printed after the lockfile:\n%s", out)
			}
		})
	}
}

// The Build API rejects workspace repositories for resolution; caib forwards
// them like a build does instead of keeping its own copy of that rule.
func TestResolveForwardsWorkspaceRepos(t *testing.T) {
	const repo = "my-ws:/workspace/export/rpms"
	for _, tc := range []struct {
		name  string
		extra []string
		local string
	}{
		{name: "extra repo", extra: []string{repo}},
		{name: "local repo", local: repo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := filepath.Join(t.TempDir(), "example.aib.yml")
			if err := os.WriteFile(manifest, []byte("name: example\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var got buildcontract.BuildRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/v1/builds" {
					_, _ = fmt.Fprint(w, `{}`)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
					t.Error(err)
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(w, `{"error":"resolveOnly cannot use workspace repositories"}`)
			}))
			defer srv.Close()
			opts := newTestOpts()
			opts.Connection.ServerURL = srv.URL
			opts.Connection.AuthToken = "test-token"
			opts.Build.Architecture = "arm64"
			opts.Build.Name = "resolve-test"
			opts.Output.Timeout = 1
			opts.Build.DefineFiles = []string{}
			opts.Build.CustomDefs = []string{}
			opts.Build.ExtraRepos = tc.extra
			opts.Build.LocalRepo = tc.local
			err := NewHandler(opts).resolveLockfile(context.Background(), &cobra.Command{}, manifest)
			if err == nil || !strings.Contains(err.Error(), "workspace repositories") {
				t.Fatalf("err = %v", err)
			}
			if !reflect.DeepEqual(got.ExtraRepos, tc.extra) || got.LocalWorkspaceRepo != tc.local {
				t.Fatalf("workspace repos not forwarded: extra=%v local=%q", got.ExtraRepos, got.LocalWorkspaceRepo)
			}
		})
	}
}

func TestResolveSubmitsMode(t *testing.T) {
	for _, mode := range []buildcontract.Mode{buildcontract.ModePackage, buildcontract.ModeBootc} {
		t.Run(string(mode), func(t *testing.T) {
			manifest := filepath.Join(t.TempDir(), "example.aib.yml")
			if err := os.WriteFile(manifest, []byte("name: example\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var got buildcontract.BuildRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodPost || r.URL.Path != "/v1/builds" {
					_, _ = fmt.Fprint(w, `{}`)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
					t.Error(err)
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(w, `{"error":"stop"}`)
			}))
			defer srv.Close()
			opts := newTestOpts()
			opts.Connection.ServerURL = srv.URL
			opts.Connection.AuthToken = "test-token"
			opts.Build.Architecture = "arm64"
			opts.Build.Distro = "autosd"
			opts.Build.Target = "qemu"
			opts.Build.Name = "resolve-test"
			opts.Build.Mode = string(mode)
			opts.Output.Timeout = 1
			opts.Build.DefineFiles = []string{}
			opts.Build.CustomDefs = []string{}
			err := NewHandler(opts).resolveLockfile(context.Background(), &cobra.Command{}, manifest)
			if err == nil || !strings.Contains(err.Error(), "stop") {
				t.Fatalf("err = %v", err)
			}
			if got.Mode != mode {
				t.Fatalf("mode = %q, want %q", got.Mode, mode)
			}
		})
	}
}
