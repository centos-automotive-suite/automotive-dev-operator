package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	jmpClient = "endpoint: grpc.example.com:443\nmetadata:\n  name: me\n"
	quayAuths = `{"auths":{"quay.io":{"auth":"dTpw"}}}`
)

// testRunCLI runs caib against a Build API that answers with run, and returns
// what it printed, its exit code and the requests that changed something.
type testRunCLI struct {
	run     buildcontract.TestRun
	refuse  int    // status of a refused create
	onGet   func() // runs when the CLI asks for the run
	created *buildcontract.TestRunRequest
	calls   []string
}

func (c *testRunCLI) exec(t *testing.T, args ...string) (string, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls = append(c.calls, r.Method+" "+r.URL.RequestURI())
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/tests":
			if c.refuse != 0 {
				http.Error(w, `{"error":"refused"}`, c.refuse)
				return
			}
			c.created = &buildcontract.TestRunRequest{}
			if err := json.NewDecoder(r.Body).Decode(c.created); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(buildcontract.TestRun{Name: "demo", Phase: api.TestRunPending})
		case "GET /v1/tests":
			_ = json.NewEncoder(w).Encode([]buildcontract.TestRun{c.run})
		case "GET /v1/tests/demo":
			if c.onGet != nil {
				c.onGet()
			}
			_ = json.NewEncoder(w).Encode(c.run)
		case "GET /v1/tests/demo/logs":
			_, _ = io.WriteString(w, "suite output\n"+buildcontract.LogStreamCompleted+"\n")
		case "POST /v1/tests/demo/cancel", "DELETE /v1/tests/demo":
			_, _ = io.WriteString(w, "{}")
		case "GET /v1/builds/my-build":
			_, _ = io.WriteString(w, `{"name":"my-build","diskImage":"quay.io/org/built:v1"}`)
		case "GET /v1/catalog/images/qa-ebbr":
			_, _ = io.WriteString(w, `{"name":"qa-ebbr","registryUrl":"quay.io/org/catalog:v1"}`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	return runCaib(t, server.URL, args...)
}

// runCaib runs the command tree with a Jumpstarter client and credentials for
// quay.io, and returns its stdout and error.
func runCaib(t *testing.T, server string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	for path, content := range map[string]string{
		"jumpstarter/config.yaml":     "config:\n  current-client: me\n",
		"jumpstarter/clients/me.yaml": jmpClient,
		"auth.json":                   quayAuths,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(home, path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{
		"HOME": home, "XDG_CONFIG_HOME": home, "XDG_RUNTIME_DIR": home, "DOCKER_CONFIG": home, "JMP_CLIENT_CONFIG_HOME": "",
		"REGISTRY_AUTH_FILE": filepath.Join(home, "auth.json"), "REGISTRY_USERNAME": "", "REGISTRY_PASSWORD": "",
		"CAIB_SERVER": server, "CAIB_TOKEN": "token",
	} {
		t.Setenv(name, value)
	}
	t.Cleanup(func() { clilog.SetQuiet(false) })

	stdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	output := make(chan string)
	go func() {
		data, _ := io.ReadAll(r)
		output <- string(data)
	}()
	root := newRootCmd()
	root.SetArgs(args)
	root.SetErr(io.Discard)
	err = execute(root)
	_ = w.Close()
	return <-output, err
}

func finishedRun(phase api.TestRunPhase, message string) buildcontract.TestRun {
	bootMillis := int64(41234)
	leased := metav1.NewTime(time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	flashing, booting := metav1.NewTime(leased.Add(2*time.Minute)), metav1.NewTime(leased.Add(8*time.Minute))
	return buildcontract.TestRun{
		Name: "demo", Phase: phase, Message: message, Image: "quay.io/org/disk@sha256:aaa", Target: "ride4", Exporter: "board-7",
		RequestedBy: "bob", TaskRunName: "testrun-1", Measurements: &api.TestRunMeasurements{BootMillis: &bootMillis},
		Steps: []api.TestRunStep{{Name: "lease", StartTime: leased, CompletionTime: &flashing}, {Name: "flash", StartTime: flashing, CompletionTime: &booting}},
	}
}

// git bisect run reads 1 as a bad revision and 125 as one it cannot test, so
// only an image that Failed may exit 1.
func TestImageTestExitCodes(t *testing.T) {
	const image = "quay.io/org/disk:v1"
	passed := finishedRun(api.TestRunPassed, "")
	for _, tc := range []struct {
		name   string
		run    buildcontract.TestRun
		refuse int
		args   []string
		want   int
		error  string
	}{
		{name: "passed", run: passed, args: []string{image}},
		{name: "failed", run: finishedRun(api.TestRunFailed, "the suite exited with code 3"), args: []string{image}, want: 1, error: "the suite exited with code 3"},
		{name: "error", run: finishedRun(api.TestRunError, "no board was free"), args: []string{image}, want: 125, error: "no board was free"},
		{name: "cancelled", run: finishedRun(api.TestRunCancelled, "the run was cancelled"), args: []string{image}, want: 125, error: "the run was cancelled"},
		{name: "failed as JSON", run: finishedRun(api.TestRunFailed, "no boot"), args: []string{image, "--output-format", "json"}, want: 1, error: "no boot"},
		{name: "not waited for", run: finishedRun(api.TestRunFailed, ""), args: []string{image, "--wait=false"}},
		{name: "follow waits", run: finishedRun(api.TestRunFailed, ""), args: []string{image, "--wait=false", "--follow"}, want: 1},
		{name: "refused", refuse: http.StatusBadRequest, args: []string{image}, want: 125, error: "refused"},
		{name: "no image", args: nil, want: 125, error: "--build"},
		{name: "two images", args: []string{image, "pytest"}, want: 125, error: "after --"},
		{name: "image and build", args: []string{image, "--build", "my-build"}, want: 125, error: "--build"},
		{name: "empty suite command", args: []string{image, "--"}, want: 125, error: "no suite command after --"},
		{name: "suite without command", args: []string{image, "--suite-url", "https://example.com/tests"}, want: 125, error: "suite command"},
		{name: "suite ref without URL", args: []string{image, "--suite-ref", "v1", "--", "pytest"}, want: 125, error: "--suite-url"},
		{name: "no flash without lease", args: []string{image, "--no-flash"}, want: 125, error: "--lease"},
		{name: "lease and duration", args: []string{image, "--lease", "l", "--lease-duration", "01:00:00"}, want: 125, error: "lease-duration"},
		{name: "lease and release policy", args: []string{image, "--lease", "l", "--release-lease", "always"}, want: 125, error: "release-lease"},
		{name: "bad release policy", args: []string{image, "--release-lease", "sometimes"}, want: 125, error: "always, on-success or never"},
		{name: "bad lease tag", args: []string{image, "--lease-tag", "nope"}, want: 125, error: "tag"},
		{name: "no Jumpstarter client", args: []string{image, "--client", "/nonexistent"}, want: 125, error: "/nonexistent"},
		{name: "bad output format", args: []string{image, "--output-format", "xml"}, want: 125, error: "xml"},
		{name: "unknown flag", args: []string{image, "--nope"}, want: 125, error: "caib image test --help"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &testRunCLI{run: tc.run, refuse: tc.refuse}
			_, err := cli.exec(t, append([]string{"image", "test"}, tc.args...)...)
			if got := exitCode(err); got != tc.want {
				t.Errorf("exit code %d, want %d (%v)", got, tc.want, err)
			}
			if tc.error != "" && (err == nil || !strings.Contains(err.Error(), tc.error)) {
				t.Errorf("error %v does not say %q", err, tc.error)
			}
			if tc.want == 125 && tc.run.Name == "" && tc.refuse == 0 && len(cli.calls) != 0 {
				t.Errorf("unusable arguments reached the Build API: %v", cli.calls)
			}
		})
	}
	t.Run("unreachable server", func(t *testing.T) {
		if _, err := runCaib(t, "http://127.0.0.1:1", "image", "test", image); exitCode(err) != 125 {
			t.Errorf("exit code %d, want 125 (%v)", exitCode(err), err)
		}
	})
	t.Run("other commands", func(t *testing.T) {
		if _, err := runCaib(t, "http://127.0.0.1:1", "image", "flash", image, "--nope"); exitCode(err) != 1 {
			t.Errorf("exit code %d, want 1 (%v)", exitCode(err), err)
		}
	})
}

func TestImageTestRequest(t *testing.T) {
	quay := &buildcontract.RegistryCredentials{Enabled: true, AuthType: "docker-config", RegistryURL: "quay.io", DockerConfig: quayAuths}
	for _, tc := range []struct {
		name string
		args []string
		want buildcontract.TestRunRequest
	}{
		{"boot check", []string{"registry.example.com/disk:v1", "-t", "ride4"},
			buildcontract.TestRunRequest{ImageRef: "registry.example.com/disk:v1", Target: "ride4"}},
		{"catalog image", []string{"qa-ebbr"},
			buildcontract.TestRunRequest{CatalogImage: "qa-ebbr", RegistryCredentials: quay}},
		{"build with a suite", []string{"--build", "my-build", "--suite-url", "https://example.com/tests", "--suite-ref", "v1.4",
			"--suite-path", "smoke", "--suite-secret", "git", "--timeout", "90", "--", "pytest", "-k", "a b", "--build", "x"},
			buildcontract.TestRunRequest{Build: "my-build", TimeoutMinutes: 90, RegistryCredentials: quay, Suite: &api.TestSuite{
				Git:     &api.TestSuiteGit{URL: "https://example.com/tests", Revision: "v1.4", Path: "smoke", CredentialsSecretRef: "git"},
				Command: []string{"pytest", "-k", "a b", "--build", "x"},
			}}},
		{"suite without Git", []string{"registry.example.com/disk:v1", "--", "j", "power", "cycle"},
			buildcontract.TestRunRequest{ImageRef: "registry.example.com/disk:v1", Suite: &api.TestSuite{Command: []string{"j", "power", "cycle"}}}},
		{"flashed board", []string{"registry.example.com/disk:v1", "--lease", "lease-1", "--no-flash"},
			buildcontract.TestRunRequest{ImageRef: "registry.example.com/disk:v1", LeaseName: "lease-1", SkipFlash: true}},
		{"new lease", []string{"registry.example.com/disk:v1", "-n", "demo", "--exporter", "board=x", "--flash-cmd", "j storage flash",
			"--lease-duration", "02:00:00", "--lease-tag", "a=1", "--lease-tag", "b=2", "--release-lease", "never"},
			buildcontract.TestRunRequest{ImageRef: "registry.example.com/disk:v1", Name: "demo", ExporterSelector: "board=x", FlashCmd: "j storage flash",
				LeaseDuration: "02:00:00", LeaseTags: "a=1,b=2", ReleaseLease: api.ReleaseLeaseNever}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.ClientConfig = base64.StdEncoding.EncodeToString([]byte(jmpClient))
			if tc.want.TimeoutMinutes == 0 {
				tc.want.TimeoutMinutes = 60
			}
			if tc.want.ReleaseLease == "" {
				tc.want.ReleaseLease = api.ReleaseLeaseOnSuccess
			}
			cli := &testRunCLI{}
			if _, err := cli.exec(t, append([]string{"image", "test", "--wait=false"}, tc.args...)...); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*cli.created, tc.want) {
				got, _ := json.Marshal(cli.created)
				want, _ := json.Marshal(tc.want)
				t.Errorf("request\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestImageTestOutput(t *testing.T) {
	const image = "quay.io/org/disk:v1"
	withLease := func(run buildcontract.TestRun, state api.TestRunLeaseState) buildcontract.TestRun {
		run.Lease = &api.TestRunLease{ID: "lease-1", State: state}
		return run
	}
	passed, failed := finishedRun(api.TestRunPassed, ""), finishedRun(api.TestRunFailed, "no boot")
	for _, tc := range []struct {
		name      string
		run       buildcontract.TestRun
		args      []string
		want, not []string
	}{
		{"passed", withLease(passed, api.TestRunLeaseReleased), nil, []string{"passed", "41.2s", "board-7", "lease 2m0s, flash 6m0s", "board was released"}, []string{"lease-1", "suite output"}},
		{"kept board", withLease(failed, api.TestRunLeaseHeld), nil, []string{"jmp shell --lease lease-1", "jmp delete leases lease-1"}, []string{"released"}},
		{"release failed", withLease(passed, api.TestRunLeaseReleaseFailed), nil, []string{"passed", "jmp delete leases lease-1"}, []string{"jmp shell", "was released"}},
		{"lease of the user's own", passed, nil, []string{"passed"}, []string{"leased", "released"}},
		{"followed", passed, []string{"--follow"}, []string{"suite output", "passed"}, nil},
		{"not waited for", passed, []string{"--wait=false"}, []string{"caib test-run logs demo"}, []string{"passed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, _ := (&testRunCLI{run: tc.run}).exec(t, append([]string{"image", "test", image}, tc.args...)...)
			for _, want := range tc.want {
				if !strings.Contains(output, want) {
					t.Errorf("no %q in:\n%s", want, output)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(output, not) {
					t.Errorf("%q in:\n%s", not, output)
				}
			}
		})
	}
	t.Run("JSON", func(t *testing.T) {
		output, err := (&testRunCLI{run: failed}).exec(t, "image", "test", image, "--follow", "--output-format", "json")
		var run buildcontract.TestRun
		if jsonErr := json.Unmarshal([]byte(output), &run); jsonErr != nil || run.Phase != api.TestRunFailed || exitCode(err) != 1 {
			t.Errorf("stdout is not the run (%v), or the verdict got lost (%v):\n%s", jsonErr, err, output)
		}
	})
}

// The verdict comes first and the release after it.
func TestImageTestWaitsForTheRelease(t *testing.T) {
	cli := &testRunCLI{run: finishedRun(api.TestRunFailed, "no boot")}
	cli.run.Lease = &api.TestRunLease{ID: "lease-1", State: api.TestRunLeaseReleasing}
	polls := 0
	cli.onGet = func() {
		if polls++; polls == 2 {
			cli.run.Lease = &api.TestRunLease{ID: "lease-1", State: api.TestRunLeaseReleased}
		}
	}
	output, err := cli.exec(t, "image", "test", "quay.io/org/disk:v1", "--release-lease", "always")
	if polls != 2 || !strings.Contains(output, "board was released") || exitCode(err) != 1 {
		t.Errorf("%d polls, exit code %d, output:\n%s", polls, exitCode(err), output)
	}
}

func TestImageTestInterruptDetaches(t *testing.T) {
	running := buildcontract.TestRun{Name: "demo", Phase: api.TestRunTesting}
	cli := &testRunCLI{run: running, onGet: func() { _ = syscall.Kill(syscall.Getpid(), syscall.SIGINT) }}
	_, err := cli.exec(t, "image", "test", "quay.io/org/disk:v1")
	if exitCode(err) != 130 || !strings.Contains(err.Error(), "caib test-run cancel demo") {
		t.Errorf("exit code %d (%v)", exitCode(err), err)
	}
	for _, call := range cli.calls {
		if strings.Contains(call, "cancel") {
			t.Errorf("detaching cancelled the run: %v", cli.calls)
		}
	}
}

func TestTestRunCommands(t *testing.T) {
	run := finishedRun(api.TestRunFailed, "no boot")
	run.Lease = &api.TestRunLease{ID: "lease-1", State: api.TestRunLeaseReleaseFailed, Message: "token expired"}
	run.Steps = append(run.Steps, api.TestRunStep{Name: "boot", StartTime: *run.Steps[1].CompletionTime})
	run.Suite = &api.TestSuite{Git: &api.TestSuiteGit{URL: "https://example.com/tests", Path: "smoke"}, Command: []string{"pytest", "-x"}}
	run.SuiteCommit = "abc123"
	for _, tc := range []struct {
		args string
		call string
		want []string
	}{
		{"list", "GET /v1/tests?all=false", []string{"NAME", "demo", "Failed", "ride4", "board-7", "41.2s", "bob"}},
		{"list --all --build b --target ride4 --digest sha256:a", "GET /v1/tests?all=true&build=b&digest=sha256%3Aa&target=ride4", nil},
		{"list --output-format json", "GET /v1/tests?all=false", []string{`"name": "demo"`}},
		{"show demo", "GET /v1/tests/demo", []string{"no boot", "pytest -x", "https://example.com/tests", "abc123", "lease-1 (ReleaseFailed: token expired)",
			"Step lease", "2m0s", "Step flash", "6m0s", "Step boot", "since 2026-12-24T10:08:00Z", "quay.io/org/disk@sha256:aaa"}},
		{"show demo --output-format json", "GET /v1/tests/demo", []string{`"phase": "Failed"`}},
		{"logs demo", "GET /v1/tests/demo/logs?follow=true", []string{"suite output", "Failed", "no boot"}},
		{"cancel demo", "POST /v1/tests/demo/cancel", []string{"demo"}},
		{"delete demo", "DELETE /v1/tests/demo", []string{"demo"}},
	} {
		t.Run(tc.args, func(t *testing.T) {
			cli := &testRunCLI{run: run}
			output, err := cli.exec(t, append([]string{"test-run"}, strings.Fields(tc.args)...)...)
			if err != nil {
				t.Fatal(err)
			}
			if last := cli.calls[len(cli.calls)-1]; last != tc.call {
				t.Errorf("called %v, want %s", cli.calls, tc.call)
			}
			for _, want := range tc.want {
				if !strings.Contains(output, want) {
					t.Errorf("no %q in:\n%s", want, output)
				}
			}
		})
	}
	t.Run("missing server", func(t *testing.T) {
		_, err := runCaib(t, "", "test-run", "list")
		if err == nil || !strings.Contains(fmt.Sprint(err), "server URL required") {
			t.Errorf("error: %v", err)
		}
	})
}
