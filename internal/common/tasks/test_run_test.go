package tasks

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
)

// fakeJmp stands in for jmp. Each jmp get leases prints the next line of
// $LEASES, and the last one from then on. With a lease's name it prints $LEASE,
// and fails without one. jmp explains failures on stderr. Each jmp shell behaves as the next
// word of $SHELLS says: run the command, or end as jmp does when the lease has
// ended, the board cannot be reached, or the lease ends during the command.
const fakeJmp = `#!/bin/bash
echo "$*" >> "$STATE/calls"
next() { # name, values: one per line
    n=$(($(cat "$STATE/$1" 2>/dev/null || echo 0) + 1))
    echo "$n" > "$STATE/$1"
    line=$(sed -n "${n}p" <<< "$2")
    echo "${line:-$(tail -n 1 <<< "$2")}"
}
case "$1" in
    login) ;;
    create) [[ "${CREATE_EXIT:-0}" == 0 ]] || { echo "Error: not allowed" >&2; exit "$CREATE_EXIT"; } ;;
    delete) [[ "${DELETE_EXIT:-0}" == 0 ]] || { printf 'Trying\nError: token expired\n\n' >&2; exit "$DELETE_EXIT"; } ;;
    get)
        # jmp get leases --client-config FILE [NAME] -o json
        if [[ "$5" != -o ]]; then
            echo "$LEASE"
            [[ -n "$LEASE" ]]
            exit
        fi
        leases=$(next leases "$LEASES")
        [[ "$leases" == fail ]] && { echo "Error: unavailable" >&2; exit 1; }
        [[ "$leases" == crash ]] && exit 3
        echo "$leases"
        ;;
    shell)
        while [[ "$1" != -- ]]; do shift; done
        shift
        case "$(next shells "$SHELLS")" in
            run) exec "$@" ;;
            lease-ended-exit-0) exit 0 ;;
            unreachable) exit 1 ;;
            lease-ends-during) "$@" & sleep 1; kill -HUP $!; wait $!; exit 129 ;;
        esac
        ;;
esac
`

type testRunStepResult struct {
	ok      bool
	output  string
	results map[string]string
	calls   []string
}

// runTestRunStep runs a step of test_run.py with the given files on Python's
// path and fakeJmp as jmp.
func runTestRunStep(t *testing.T, step string, config testRunConfig, env []string, modules map[string]string) testRunStepResult {
	t.Helper()
	dir := t.TempDir()
	put := func(name, content string, mode os.FileMode) string {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return file
	}
	script := put("test_run.py", testRunScript, 0o644)
	put("bin/jmp", fakeJmp, 0o755)
	put("state/calls", "", 0o644)
	client := put("client.yaml", "token\n", 0o600)
	for name, content := range modules {
		put("modules/"+name, content, 0o644)
	}
	results := filepath.Join(dir, "results")
	if err := os.Mkdir(results, 0o755); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("python3", script, step)
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
		"PYTHONPATH="+filepath.Join(dir, "modules"),
		"STATE="+filepath.Join(dir, "state"),
		"RESULTS_DIR="+results,
		"JMP_CLIENT_CONFIG="+client,
		"TEST_RUN_CONFIG="+base64.StdEncoding.EncodeToString(encoded),
		"POLL_SECONDS=0.01",
	)
	cmd.Env = append(cmd.Env, env...)
	output, err := cmd.CombinedOutput()
	got := testRunStepResult{ok: err == nil, output: string(output), results: map[string]string{}}
	entries, err := os.ReadDir(results)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(results, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got.results[entry.Name()] = string(data)
	}
	calls, err := os.ReadFile(filepath.Join(dir, "state/calls"))
	if err != nil {
		t.Fatal(err)
	}
	got.calls = strings.Split(strings.TrimSpace(string(calls)), "\n")
	return got
}

// expectVerdict checks what a step tells the controller. An empty failure and
// error mean that the step passed.
func (r testRunStepResult) expectVerdict(t *testing.T, failure, runError string) {
	t.Helper()
	if wantOK := failure == "" && runError == ""; r.ok != wantOK {
		t.Errorf("step passed = %v, want %v", r.ok, wantOK)
	}
	for name, want := range map[string]string{TestRunResultFailure: failure, TestRunResultError: runError} {
		got, written := r.results[name]
		if written != (want != "") || !strings.Contains(got, want) {
			t.Errorf("result %s = %q, want one with %q", name, got, want)
		}
		if len(got) > 1000 || !utf8.ValidString(got) {
			t.Errorf("result %s has %d bytes, valid UTF-8: %v", name, len(got), utf8.ValidString(got))
		}
	}
	if t.Failed() {
		t.Logf("output:\n%s", r.output)
	}
}

func (r testRunStepResult) called(command string) string {
	for _, call := range r.calls {
		if strings.HasPrefix(call, command) {
			return call
		}
	}
	return ""
}

const (
	leaseWaiting = `{"leases": [{"name": "other", "exporter": "rpi-9", "conditions": []}, {"name": "lease-1", "exporter": "", "conditions": [{"type": "Pending", "status": "True"}]}]}`
	leaseOnBoard = `{"leases": [{"name": "lease-1", "exporter": "rpi-1", "conditions": [{"type": "Ready", "status": "True"}]}]}`
	leaseGone    = `{"leases": [{"name": "other", "exporter": "rpi-9", "conditions": []}]}`

	endedExpired       = `{"name": "lease-1", "exporter": "rpi-1", "conditions": [{"type": "Ready", "status": "False", "message": "expired"}]}`
	endedUnsatisfiable = `{"name": "lease-1", "exporter": "", "conditions": [{"type": "Unsatisfiable", "status": "True", "message": "No exporter matches the selector board=rpi"}]}`
)

func TestTestRunLeaseStep(t *testing.T) {
	created := testRunConfig{LeaseID: "lease-1", CreateLease: true, Selector: "board=rpi", LeaseDuration: "03:00:00", LeaseTags: "platform=caib,build-name=demo", BoardWaitSeconds: 20}
	named := created
	named.CreateLease = false
	impatient := created
	impatient.BoardWaitSeconds = 0
	for _, tc := range []struct {
		name         string
		config       testRunConfig
		leases       []string
		ended        string
		createExit   string
		wantExporter string
		wantError    string
	}{
		{name: "waits for a board", config: created, leases: []string{leaseWaiting, leaseWaiting, leaseOnBoard}, wantExporter: "rpi-1"},
		{name: "waits for the named lease's board", config: named, leases: []string{leaseWaiting, leaseOnBoard}, wantExporter: "rpi-1"},
		{name: "survives a failed lookup", config: created, leases: []string{"fail", leaseOnBoard}, wantExporter: "rpi-1"},
		{name: "lease cannot be created", config: created, createExit: "1", leases: []string{leaseGone}, wantError: "could not create a lease for board=rpi: not allowed"},
		{name: "named lease has ended", config: named, leases: []string{leaseGone}, ended: endedExpired, wantError: "lease lease-1 has ended"},
		{name: "named lease does not exist", config: named, leases: []string{leaseGone}, wantError: "lease lease-1 has ended or does not exist"},
		{name: "no board matches", config: created, leases: []string{leaseWaiting, leaseGone}, ended: endedUnsatisfiable, wantError: "No exporter matches the selector board=rpi"},
		{name: "no board in time", config: impatient, leases: []string{leaseWaiting}, wantError: "no board was free within 0 minutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runTestRunStep(t, "lease", tc.config, []string{"LEASES=" + strings.Join(tc.leases, "\n"), "LEASE=" + tc.ended, "CREATE_EXIT=" + tc.createExit}, nil)
			got.expectVerdict(t, "", tc.wantError)
			if got.results[TestRunResultExporter] != tc.wantExporter {
				t.Errorf("exporter = %q, want %q", got.results[TestRunResultExporter], tc.wantExporter)
			}
			create := got.called("create lease")
			if (create != "") != tc.config.CreateLease {
				t.Fatalf("create call = %q, want one: %v", create, tc.config.CreateLease)
			}
			if want := "--lease-id lease-1 -l board=rpi --duration 03:00:00 --tag platform=caib --tag build-name=demo -o name"; tc.config.CreateLease && !strings.HasSuffix(create, want) {
				t.Errorf("create call = %q, want it to end with %q", create, want)
			}
		})
	}
}

func TestTestRunSuiteStep(t *testing.T) {
	const ref = "quay.io/org/disk@sha256:abc"
	for _, tc := range []struct {
		name                   string
		command                []string
		shells                 []string
		timeout                int32
		wantFailure, wantError string
	}{
		{name: "passes", command: []string{"true"}},
		{name: "sees the image and its target", command: []string{"sh", "-c", `test "$CAIB_IMAGE_REF $CAIB_IMAGE_DIGEST $CAIB_TARGET" = "` + ref + ` sha256:abc ride4"`}},
		{name: "gets its arguments unchanged", command: []string{"sh", "-c", `test "$1" = 'a $$ $(params.image-ref) b'`, "sh", "a $$ $(params.image-ref) b"}},
		{name: "fails", command: []string{"sh", "-c", "exit 3"}, wantFailure: "the suite exited with code 3"},
		{name: "is killed", command: []string{"sh", "-c", "kill -SEGV $$"}, wantFailure: "the suite exited with code 139"},
		{name: "hangs", command: []string{"sleep", "60"}, timeout: 1, wantFailure: "the suite did not finish within"},
		{name: "cannot test the image", command: []string{"sh", "-c", "exit 125"}, wantError: "could not test the image"},
		{name: "does not exist", command: []string{"no-such-suite"}, wantError: "could not start the suite"},
		{name: "lease ended before it started and jmp exits 0", command: []string{"true"}, shells: []string{"lease-ended-exit-0"}, wantError: "suite-command did not finish"},
		{name: "board unreachable", command: []string{"true"}, shells: []string{"unreachable"}, wantError: "suite-command did not finish"},
		{name: "lease ends during the suite", command: []string{"sleep", "3"}, shells: []string{"lease-ends-during"}, wantError: "suite-command did not finish"},
		{name: "fails because the board is gone", command: []string{"false"}, shells: []string{"run", "unreachable"}, wantError: "probe did not finish"},
		{name: "hangs because the board is gone", command: []string{"sleep", "60"}, timeout: 1, shells: []string{"run", "unreachable"}, wantError: "probe did not finish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := testRunConfig{LeaseID: "lease-1", SuiteCommand: tc.command, SuiteDirectory: t.TempDir(), SuiteTimeoutSeconds: 30, ImageRef: ref, Target: "ride4"}
			if tc.timeout != 0 {
				config.SuiteTimeoutSeconds = tc.timeout
			}
			if tc.shells == nil {
				tc.shells = []string{"run"}
			}
			got := runTestRunStep(t, "suite", config, []string{"SHELLS=" + strings.Join(tc.shells, "\n")}, nil)
			got.expectVerdict(t, tc.wantFailure, tc.wantError)
		})
	}
}

// fakeBoard is a jumpstarter client whose console prints $BEFORE until the
// power goes off and $AFTER once it is back on.
var fakeBoard = map[string]string{
	"pexpect.py":                     "class TIMEOUT(Exception): pass\nclass EOF(Exception): pass\n",
	"jumpstarter/__init__.py":        "",
	"jumpstarter/common/__init__.py": "",
	"jumpstarter/common/utils.py": `
import contextlib, os, types
import pexpect

class Board:
    def __init__(self):
        self.pending = os.environ["BEFORE"].encode()
        self.power = []
    def off(self):
        self.power.append("off")
    def on(self):
        assert self.power == ["off"], self.power
        self.pending += os.environ["AFTER"].encode()
    @contextlib.contextmanager
    def pexpect(self):
        yield self
    def read_nonblocking(self, size, timeout):
        if not self.pending:
            raise pexpect.TIMEOUT
        data, self.pending = self.pending, b""
        return data
    def expect(self, pattern, timeout):
        if not pattern.search(self.pending):
            raise pexpect.EOF if os.environ.get("CLOSES") else pexpect.TIMEOUT

@contextlib.contextmanager
def env():
    board = Board()
    dutlink = types.SimpleNamespace(children={"power": board, "console": board})
    yield types.SimpleNamespace(children={"power": board, "serial": board, "dutlink": dutlink})
`,
}

func TestTestRunBootStep(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		power, console         string
		pattern                string
		before, after          string
		closes                 string
		shells                 []string
		wantFailure, wantError string
	}{
		{name: "boots", before: "old", after: "Linux\nlocalhost login: "},
		{name: "nested drivers", power: "dutlink.power", console: "dutlink.console", after: "login:"},
		{name: "does not boot", after: "Kernel panic", wantFailure: "did not print 'login:' within 7 seconds"},
		{name: "prompt from before the power cycle does not count", before: "localhost login: ", after: "Kernel panic", wantFailure: "did not print"},
		{name: "console closes", after: "Linux", closes: "1", wantError: "console closed"},
		{name: "no such driver", power: "dutlink.relay", wantError: "no 'relay' among console, power"},
		{name: "bad pattern", pattern: "login(", wantError: "is not a regular expression"},
		{name: "long pattern", pattern: strings.Repeat("é", 1000), after: "Linux", wantFailure: "did not print 'éé"},
		{name: "lease ended and jmp exits 0", shells: []string{"lease-ended-exit-0"}, wantError: "boot-check did not finish"},
		{name: "does not boot because the board is gone", after: "Linux", shells: []string{"run", "unreachable"}, wantError: "probe did not finish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orDefault := func(value, fallback string) string {
				if value == "" {
					return fallback
				}
				return value
			}
			config := testRunConfig{
				LeaseID: "lease-1", BootTimeoutSeconds: 7,
				ReadyPattern:  orDefault(tc.pattern, "login:"),
				PowerDriver:   orDefault(tc.power, "power"),
				ConsoleDriver: orDefault(tc.console, "serial"),
			}
			if tc.shells == nil {
				tc.shells = []string{"run"}
			}
			env := []string{"SHELLS=" + strings.Join(tc.shells, "\n"), "BEFORE=" + tc.before, "AFTER=" + tc.after, "CLOSES=" + tc.closes}
			got := runTestRunStep(t, "boot", config, env, fakeBoard)
			got.expectVerdict(t, tc.wantFailure, tc.wantError)
			if booted := got.results[TestRunResultBootMillis] != ""; booted != got.ok {
				t.Errorf("boot-millis = %q", got.results[TestRunResultBootMillis])
			}
		})
	}
}

func TestTestRunReleaseStep(t *testing.T) {
	for _, tc := range []struct {
		name, leases, deleteExit string
		wantDelete               bool
		wantError                string
	}{
		{name: "ends the lease", leases: leaseOnBoard, wantDelete: true},
		{name: "ends a lease that waits for a board", leases: leaseWaiting, wantDelete: true},
		{name: "lease has ended", leases: leaseGone},
		{name: "release fails", leases: leaseOnBoard, deleteExit: "1", wantDelete: true, wantError: "could not release lease lease-1: token expired"},
		{name: "lookup fails", leases: "fail", wantError: "could not look up lease lease-1: unavailable"},
		{name: "lookup fails without a word", leases: "crash", wantError: "could not look up lease lease-1: jmp exited with code 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runTestRunStep(t, "release", testRunConfig{LeaseID: "lease-1"}, []string{"LEASES=" + tc.leases, "DELETE_EXIT=" + tc.deleteExit}, nil)
			got.expectVerdict(t, "", tc.wantError)
			if tc.deleteExit != "" && !strings.Contains(got.output, "Trying") {
				t.Errorf("jmp's own words are not in the log:\n%s", got.output)
			}
			if deleted := got.called("delete leases"); strings.HasSuffix(deleted, " lease-1") != tc.wantDelete {
				t.Errorf("delete call = %q, want one: %v", deleted, tc.wantDelete)
			}
		})
	}
}

func TestGenerateTestRunTaskRunSpec(t *testing.T) {
	plan := func(change func(*TestRunPlan)) TestRunPlan {
		p := TestRunPlan{
			Spec: api.TestRunSpec{
				Image:          api.TestRunImage{Ref: "quay.io/org/disk@sha256:abc"},
				Jumpstarter:    api.FlashSpec{ClientConfigSecretRef: "client"},
				TimeoutMinutes: 60,
			},
			LeaseID:     "lease-1",
			Boot:        api.BootCheckConfig{BootTimeoutSeconds: 300},
			BoardWait:   30 * time.Minute,
			RunnerImage: "runner",
		}
		if change != nil {
			change(&p)
		}
		return p
	}
	for _, tc := range []struct {
		name           string
		plan           TestRunPlan
		wantSteps      []string
		wantWorkspaces []string
		wantTimeout    time.Duration
		wantDirectory  string
	}{
		{
			name: "boot check", plan: plan(nil),
			wantSteps:      []string{"lease", "flash", "boot"},
			wantWorkspaces: []string{"jumpstarter-client=client"},
			wantTimeout:    30*time.Minute + 120*time.Minute + 5*time.Minute + testRunOverhead,
		},
		{
			name: "already flashed", plan: plan(func(p *TestRunPlan) { p.Spec.SkipFlash = true }),
			wantSteps:      []string{"lease", "boot"},
			wantWorkspaces: []string{"jumpstarter-client=client"},
			wantTimeout:    30*time.Minute + 5*time.Minute + testRunOverhead,
		},
		{
			name: "suite without files", plan: plan(func(p *TestRunPlan) { p.Spec.Suite = &api.TestSuite{Command: []string{"true"}} }),
			wantSteps:      []string{"lease", "flash", "boot", "suite"},
			wantWorkspaces: []string{"jumpstarter-client=client"},
			wantTimeout:    30*time.Minute + 120*time.Minute + 5*time.Minute + 60*time.Minute + testRunOverhead,
			wantDirectory:  "/workspace/suite",
		},
		{
			name: "suite from Git with every Secret", plan: plan(func(p *TestRunPlan) {
				p.Spec.Image.PullSecretRef = "pull"
				p.Spec.Suite = &api.TestSuite{Command: []string{"true"}, Git: &api.TestSuiteGit{URL: "https://example.com/tests", Path: "smoke", CredentialsSecretRef: "git"}}
			}),
			wantSteps:      []string{"clone", "lease", "flash", "boot", "suite"},
			wantWorkspaces: []string{"jumpstarter-client=client", "flash-oci-auth=pull", "git-auth=git"},
			wantTimeout:    30*time.Minute + 120*time.Minute + 5*time.Minute + 60*time.Minute + testRunOverhead,
			wantDirectory:  "/workspace/suite/.caib-source/repository/smoke",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := GenerateTestRunTaskRunSpec(tc.plan, &BuildConfig{FlashTimeoutMinutes: 120})
			expectNoAPIToken(t, spec)
			var steps, workspaces []string
			volumes := map[string]bool{}
			for _, volume := range spec.TaskSpec.Volumes {
				volumes[volume.Name] = true
			}
			for _, step := range spec.TaskSpec.Steps {
				steps = append(steps, step.Name)
				if step.Name == TestRunStepFlash && !slices.Contains(step.Env, corev1.EnvVar{Name: "RESULTS_ERROR_PATH", Value: "$(results.error.path)"}) {
					t.Error("the flash step cannot say why it failed")
				}
				for _, mount := range step.VolumeMounts {
					if !volumes[mount.Name] {
						t.Errorf("step %s mounts volume %s, which the Task lacks", step.Name, mount.Name)
					}
				}
				if step.Name == TestRunStepSuite {
					if got := decodeTestRunConfig(t, step).SuiteDirectory; got != tc.wantDirectory {
						t.Errorf("suite directory = %s, want %s", got, tc.wantDirectory)
					}
				}
			}
			for _, workspace := range spec.Workspaces {
				workspaces = append(workspaces, workspace.Name+"="+workspace.Secret.SecretName)
				if !slices.ContainsFunc(spec.TaskSpec.Workspaces, func(d tektonv1.WorkspaceDeclaration) bool { return d.Name == workspace.Name }) {
					t.Errorf("workspace %s is not declared", workspace.Name)
				}
			}
			if !slices.Equal(steps, tc.wantSteps) {
				t.Errorf("steps = %v, want %v", steps, tc.wantSteps)
			}
			if !slices.Equal(workspaces, tc.wantWorkspaces) {
				t.Errorf("workspaces = %v, want %v", workspaces, tc.wantWorkspaces)
			}
			if spec.Timeout.Duration != tc.wantTimeout {
				t.Errorf("timeout = %s, want %s", spec.Timeout.Duration, tc.wantTimeout)
			}
			for _, param := range spec.Params {
				if !slices.ContainsFunc(spec.TaskSpec.Params, func(p tektonv1.ParamSpec) bool { return p.Name == param.Name }) {
					t.Errorf("parameter %s is not declared", param.Name)
				}
				if param.Name == "lease-name" && param.Value.StringVal != "lease-1" {
					t.Errorf("the flash step uses lease %q", param.Value.StringVal)
				}
			}
		})
	}
}

func TestGenerateTestRunReleaseSpec(t *testing.T) {
	plan := TestRunPlan{Spec: api.TestRunSpec{Jumpstarter: api.FlashSpec{ClientConfigSecretRef: "client"}}, LeaseID: "lease-1", RunnerImage: "runner"}
	spec := GenerateTestRunReleaseSpec(plan)
	expectNoAPIToken(t, spec)
	if got := decodeTestRunConfig(t, spec.TaskSpec.Steps[0]).LeaseID; got != "lease-1" {
		t.Errorf("releases lease %q", got)
	}
	if results := spec.TaskSpec.Results; len(results) != 1 || results[0].Name != TestRunResultError {
		t.Errorf("results = %+v", results)
	}
	if len(spec.Workspaces) != 1 || spec.Workspaces[0].Secret.SecretName != "client" {
		t.Errorf("workspaces = %+v", spec.Workspaces)
	}
}

// A suite is the requester's code, and nothing in a TestRun's pods calls the
// Kubernetes API.
func expectNoAPIToken(t *testing.T, spec tektonv1.TaskRunSpec) {
	t.Helper()
	if spec.PodTemplate == nil || spec.PodTemplate.AutomountServiceAccountToken == nil || *spec.PodTemplate.AutomountServiceAccountToken {
		t.Error("the pod mounts a Kubernetes API token")
	}
}

func decodeTestRunConfig(t *testing.T, step tektonv1.Step) testRunConfig {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(step.Env[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var config testRunConfig
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

// The clone step appends to clone_git_source.sh, which must leave the shell in
// the checkout for that to work.
func TestTestRunCloneStep(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "test_boot.py"), []byte("pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "tests")

	workspace := t.TempDir()
	result := filepath.Join(workspace, "suite-commit")
	// The script refuses file: repositories.
	script := strings.Replace(testRunCloneStep(&api.TestSuiteGit{}, &BuildConfig{}).Script, "git config protocol.file.allow never", "", 1)
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "SOURCE_URL=file://"+dir, "SOURCE_REVISION=", "SOURCE_WORKSPACE="+workspace, "SUITE_COMMIT_RESULT="+result)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	commit, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(commit)), git("rev-parse", "HEAD"); got != want {
		t.Errorf("suite commit = %s, want %s", got, want)
	}
	info, err := os.Stat(filepath.Join(workspace, ".caib-source/repository/test_boot.py"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o066 != 0o066 {
		t.Errorf("mode = %s, want it writable by any user", info.Mode())
	}
}
