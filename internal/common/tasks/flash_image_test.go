package tasks

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
)

// The lease-id result must name a lease the build still holds: a lease the
// script released after a failed flash is not reported.
func TestFlashLeaseIDResult(t *testing.T) {
	for _, tc := range []struct {
		name, existingLease, flashExit, deleteExit, want string
	}{
		{"flash succeeded", "", "0", "0", "lease-new"},
		{"flash failed, lease released", "", "1", "0", ""},
		{"flash failed, release failed", "", "1", "1", "lease-new"},
		{"flash failed, user lease kept", "lease-user", "1", "0", "lease-user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "client.yaml")
			if err := os.WriteFile(config, []byte("token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			result := filepath.Join(dir, "lease-id")
			script := strings.ReplaceAll(flashImageScript, "JMP_CLIENT_CONFIG_HOME=/tmp", "JMP_CLIENT_CONFIG_HOME="+dir)
			body := `
emit_progress() { :; }
timeout() { shift; "$@"; }
jmp() {
    case "$1" in
        login) ;;
        create) echo lease-new ;;
        shell) return "$FLASH_EXIT" ;;
        delete) return "$DELETE_EXIT" ;;
        *) return 1 ;;
    esac
}
` + script
			cmd := exec.Command("bash", "-c", body)
			cmd.Env = append(os.Environ(),
				"JMP_CLIENT_CONFIG="+config,
				"RESULTS_LEASE_ID_PATH="+result,
				"IMAGE_REF=registry/image:tag",
				"EXPORTER_SELECTOR=board=rpi",
				"EXISTING_LEASE="+tc.existingLease,
				"FLASH_EXIT="+tc.flashExit,
				"DELETE_EXIT="+tc.deleteExit,
			)
			out, _ := cmd.CombinedOutput()
			data, err := os.ReadFile(result)
			if err != nil {
				t.Fatalf("reading lease-id result: %v\n%s", err, out)
			}
			if string(data) != tc.want {
				t.Fatalf("lease-id result = %q, want %q\n%s", data, tc.want, out)
			}
		})
	}
}

// A TestRun shows the error result as its message, so it has to say what
// Jumpstarter said. A build's flash task declares no such result.
func TestFlashErrorResult(t *testing.T) {
	const uboot = "Flash operation failed after 4 attempts (Caused by: Failed to get U-Boot prompt within 15s)"
	for _, tc := range []struct {
		name, output string
		flashExit    string
		noConfig     bool
		credentials  bool
		noResult     bool
		want         string
	}{
		{name: "flash succeeded", output: "Error: retrying", flashExit: "0"},
		{
			name: "Jumpstarter's last error", flashExit: "1",
			output: "Error: Attempt 1 failed\n                    ERROR    Flash operation failed\nError: " + uboot + "\n[12/24/26] INFO  Lease kept",
			want:   "could not flash the board: " + uboot,
		},
		{
			name: "with registry credentials", flashExit: "1", credentials: true,
			output: "Error: " + uboot, want: "could not flash the board: " + uboot,
		},
		{
			name: "a flash command that gives no reason", flashExit: "1",
			output: "custom flasher gave up", want: "could not flash the board: see the log",
		},
		{
			name: "a reason too long for a result", flashExit: "1",
			output: "Error: " + strings.Repeat("x", 5000), want: "could not flash the board: " + strings.Repeat("x", 973),
		},
		{name: "no client config", flashExit: "0", noConfig: true, want: "Jumpstarter client config not found at "},
		{name: "a build's flash", output: "Error: " + uboot, flashExit: "1", noResult: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "client.yaml")
			if tc.noConfig {
				tc.want += config
			} else if err := os.WriteFile(config, []byte("token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			wantShell := "-- sh -c flash oci://registry/image:tag"
			if tc.credentials {
				for name, value := range map[string]string{"username": "robot", "password": "two words"} {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
				wantShell = "-- env OCI_USERNAME=robot OCI_PASSWORD=two words sh -c flash oci://registry/image:tag"
			}
			result, shell := filepath.Join(dir, "error"), filepath.Join(dir, "shell")
			body := `
emit_progress() { :; }
timeout() { shift; "$@"; }
jmp() {
    case "$1" in
        login) echo "Error: Failed to refresh access token" >&2; return 1 ;;
        shell) echo "$*" > "$SHELL_CALL"; printf '%b\n' "$FLASH_OUTPUT" >&2; return "$FLASH_EXIT" ;;
        *) return 1 ;;
    esac
}
` + strings.ReplaceAll(flashImageScript, "JMP_CLIENT_CONFIG_HOME=/tmp", "JMP_CLIENT_CONFIG_HOME="+dir)
			cmd := exec.Command("bash", "-c", body)
			cmd.Env = append(os.Environ(),
				"JMP_CLIENT_CONFIG="+config,
				"IMAGE_REF=registry/image:tag",
				"EXPORTER_SELECTOR=board=rpi",
				"EXISTING_LEASE=lease-run",
				"FLASH_CMD=flash oci://{image_uri}",
				"FLASH_OCI_AUTH_PATH="+dir,
				"FLASH_OUTPUT="+tc.output,
				"FLASH_EXIT="+tc.flashExit,
				"SHELL_CALL="+shell,
			)
			if !tc.noResult {
				cmd.Env = append(cmd.Env, "RESULTS_ERROR_PATH="+result)
			}
			out, err := cmd.CombinedOutput()
			if wantFailure := tc.want != "" || tc.noResult; (err != nil) != wantFailure {
				t.Fatalf("flash exit = %v, want failure: %t\n%s", err, wantFailure, out)
			}
			got, err := os.ReadFile(result)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("error result = %q, want %q\n%s", got, tc.want, out)
			}
			if last := "ERROR: could not flash the board: " + uboot; tc.noResult && !strings.HasSuffix(strings.TrimSpace(string(out)), last) {
				t.Errorf("the log does not end with %q:\n%s", last, out)
			}
			if tc.noConfig {
				return
			}
			if !strings.Contains(string(out), strings.SplitN(tc.output, "\n", 2)[0]) {
				t.Errorf("the log lacks the flash command's output:\n%s", out)
			}
			if call, _ := os.ReadFile(shell); !strings.HasSuffix(strings.TrimSpace(string(call)), wantShell) {
				t.Errorf("jmp %s, want it to end with %q", call, wantShell)
			}
		})
	}
}

// The flash task reuses the workspace's lease only while it holds, or waits
// for, a board for the target, and releases only a lease it created.
func TestFlashLeaseSelection(t *testing.T) {
	// What jmp get leases -o json prints: this client's active leases. The
	// selector of a lease that holds a board is not consulted, so lease-ws,
	// acquired by exporter name, fits wherever its board does.
	const (
		onRpi1       = `{"leases": [{"name": "lease-other", "selector": "board=rpi", "exporter_name": null, "exporter": "rpi-0"}, {"name": "lease-ws", "selector": "", "exporter_name": "rpi-1", "exporter": "rpi-1"}]}`
		waiting      = `{"leases": [{"name": "lease-ws", "selector": "board=rpi", "exporter_name": null, "exporter": ""}]}`
		waitingNamed = `{"leases": [{"name": "lease-ws", "selector": "", "exporter_name": "rpi-1", "exporter": ""}]}`
		ended        = `{"leases": [{"name": "lease-other", "selector": "board=rpi", "exporter_name": null, "exporter": "rpi-0"}]}`
	)
	// What jmp get leases -l board=rpi -o json prints: the active leases whose
	// selector requires the target's labels.
	const (
		waitingForTarget = `{"leases": [{"name": "lease-ws", "selector": "board=rpi", "exporter_name": null, "exporter": ""}]}`
		noneForTarget    = `{"leases": []}`
	)
	// What jmp get exporters -l board=rpi -o json prints: the exporters whose
	// labels match the target.
	exporters := func(names ...string) string {
		entries := make([]string, len(names))
		for i, name := range names {
			entries[i] = `{"name": "` + name + `", "labels": {"board": "rpi"}}`
		}
		return `{"exporters": [` + strings.Join(entries, ", ") + `]}`
	}
	const releaseHint = "release it with: jmp delete leases lease-ws"
	for _, tc := range []struct {
		name, existingLease, workspaceLease string
		leases, targetLeases, exporters     string // what jmp get leases, jmp get leases -l and jmp get exporters print as JSON
		failGet                             string // the jmp get that fails: leases, target-leases or exporters
		wantGets                            []string
		wantCreate                          bool
		wantFlashLease, wantLog             string
		wantReleaseHint                     bool
		wantDeleted                         []string
	}{
		{
			name: "explicit lease is used as is", existingLease: "lease-user", workspaceLease: "lease-ws",
			leases: onRpi1, exporters: exporters("rpi-1"), wantFlashLease: "lease-user",
		},
		{
			name: "workspace lease on a board for the target is reused", workspaceLease: "lease-ws",
			leases: onRpi1, exporters: exporters("rpi-0", "rpi-1"), wantGets: []string{"leases", "exporters"},
			wantFlashLease: "lease-ws", wantLog: "Reusing workspace lease: lease-ws",
		},
		{
			name: "workspace lease on a board for another target is replaced", workspaceLease: "lease-ws",
			leases: onRpi1, exporters: exporters("rpi-0", "rpi-10"), wantGets: []string{"leases", "exporters"}, wantCreate: true,
			wantFlashLease: "lease-new", wantLog: "its board rpi-1 does not match board=rpi", wantReleaseHint: true,
			wantDeleted: []string{"lease-new"},
		},
		{
			name: "workspace lease waiting for a board for the target is reused", workspaceLease: "lease-ws",
			leases: waiting, targetLeases: waitingForTarget, exporters: exporters("rpi-1"), wantGets: []string{"leases", "target-leases"},
			wantFlashLease: "lease-ws", wantLog: "Reusing workspace lease: lease-ws, which is still waiting for a board",
		},
		{
			name: "workspace lease waiting for a board for another target is replaced", workspaceLease: "lease-ws",
			leases: waiting, targetLeases: noneForTarget, exporters: exporters("rpi-1"), wantGets: []string{"leases", "target-leases"}, wantCreate: true,
			wantFlashLease: "lease-new", wantLog: "the board it is waiting for may not match board=rpi", wantReleaseHint: true,
			wantDeleted: []string{"lease-new"},
		},
		{
			name: "workspace lease waiting for a named board for the target is reused", workspaceLease: "lease-ws",
			leases: waitingNamed, exporters: exporters("rpi-0", "rpi-1"), wantGets: []string{"leases", "exporters"},
			wantFlashLease: "lease-ws", wantLog: "Reusing workspace lease: lease-ws",
		},
		{
			name: "workspace lease that has ended is replaced", workspaceLease: "lease-ws",
			leases: ended, exporters: exporters("rpi-0"), wantGets: []string{"leases"}, wantCreate: true,
			wantFlashLease: "lease-new", wantLog: "Workspace lease lease-ws has ended",
			wantDeleted: []string{"lease-new"},
		},
		{
			name: "lease lookup failure fails the flash", workspaceLease: "lease-ws",
			leases: onRpi1, exporters: exporters("rpi-1"), failGet: "leases", wantGets: []string{"leases"},
		},
		{
			name: "unreadable lease list fails the flash", workspaceLease: "lease-ws",
			leases: "Error: connection refused\n", exporters: exporters("rpi-1"), wantGets: []string{"leases"},
		},
		{
			name: "exporter lookup failure fails the flash", workspaceLease: "lease-ws",
			leases: onRpi1, exporters: exporters("rpi-1"), failGet: "exporters", wantGets: []string{"leases", "exporters"},
		},
		{
			name: "target lease lookup failure fails the flash", workspaceLease: "lease-ws",
			leases: waiting, targetLeases: waitingForTarget, failGet: "target-leases", wantGets: []string{"leases", "target-leases"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "client.yaml")
			if err := os.WriteFile(config, []byte("token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			callsFile := filepath.Join(dir, "jmp-calls")
			script := strings.ReplaceAll(flashImageScript, "JMP_CLIENT_CONFIG_HOME=/tmp", "JMP_CLIENT_CONFIG_HOME="+dir)
			body := `
emit_progress() { :; }
timeout() { shift; "$@"; }
jmp() {
    printf '%s\n' "$*" >> "$JMP_CALLS"
    case "$1" in
        login) ;;
        get)
            resource=$2
            if [[ "$2" == leases && " $* " == *" -l "* ]]; then
                resource=target-leases
            fi
            case "$resource" in
                leases) printf '%s' "$ACTIVE_LEASES" ;;
                target-leases) printf '%s' "$TARGET_LEASES" ;;
                exporters) printf '%s' "$TARGET_EXPORTERS" ;;
            esac
            [[ "$resource" != "$FAIL_GET" ]]
            ;;
        create) echo lease-new ;;
        shell) return 1 ;;
        delete) ;;
        *) return 1 ;;
    esac
}
` + script
			cmd := exec.Command("bash", "-c", body)
			cmd.Env = append(os.Environ(),
				"JMP_CLIENT_CONFIG="+config,
				"JMP_CALLS="+callsFile,
				"IMAGE_REF=registry/image:tag",
				"EXPORTER_SELECTOR=board=rpi",
				"EXISTING_LEASE="+tc.existingLease,
				"WORKSPACE_LEASE="+tc.workspaceLease,
				"ACTIVE_LEASES="+tc.leases,
				"TARGET_LEASES="+tc.targetLeases,
				"TARGET_EXPORTERS="+tc.exporters,
				"FAIL_GET="+tc.failGet,
			)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("flash succeeded, want failure\n%s", out)
			}
			data, err := os.ReadFile(callsFile)
			if err != nil {
				t.Fatal(err)
			}
			calls := strings.Split(strings.TrimSpace(string(data)), "\n")
			callsTo := func(command string) []string {
				var matched []string
				for _, call := range calls {
					if strings.HasPrefix(call, command+" ") {
						matched = append(matched, call)
					}
				}
				return matched
			}

			clientConfig := filepath.Join(dir, "clients", "client.yaml")
			getCalls := map[string]string{
				"leases":        "get leases --client-config " + clientConfig + " -o json",
				"target-leases": "get leases --client-config " + clientConfig + " -l board=rpi -o json",
				"exporters":     "get exporters --client-config " + clientConfig + " -l board=rpi -o json",
			}
			var wantGets []string
			for _, resource := range tc.wantGets {
				wantGets = append(wantGets, getCalls[resource])
			}
			if got := callsTo("get"); !slices.Equal(got, wantGets) {
				t.Errorf("jmp get calls = %q, want %q\n%s", got, wantGets, out)
			}
			var wantCreates []string
			if tc.wantCreate {
				wantCreates = []string{"create lease --client-config " + clientConfig + " -l board=rpi --duration 03:00:00 -o name"}
			}
			if got := callsTo("create"); !slices.Equal(got, wantCreates) {
				t.Errorf("jmp create calls = %q, want %q\n%s", got, wantCreates, out)
			}
			shells := callsTo("shell")
			if tc.wantFlashLease == "" {
				if len(shells) != 0 {
					t.Errorf("flash ran: %q\n%s", shells, out)
				}
			} else if len(shells) != 1 || !strings.Contains(shells[0], " --lease "+tc.wantFlashLease+" ") {
				t.Errorf("flash runs = %q, want one on %s\n%s", shells, tc.wantFlashLease, out)
			}
			var deleted []string
			for _, call := range callsTo("delete") {
				fields := strings.Fields(call)
				deleted = append(deleted, fields[len(fields)-1])
			}
			if !slices.Equal(deleted, tc.wantDeleted) {
				t.Errorf("released leases = %q, want %q\n%s", deleted, tc.wantDeleted, out)
			}
			if !strings.Contains(string(out), tc.wantLog) {
				t.Errorf("log does not mention %q\n%s", tc.wantLog, out)
			}
			if got := strings.Contains(string(out), releaseHint); got != tc.wantReleaseHint {
				t.Errorf("log says %q: %t, want %t\n%s", releaseHint, got, tc.wantReleaseHint, out)
			}
		})
	}
}

// The pipeline hands the workspace's lease to the flash task, and the
// standalone flash TaskRun, which does not set it, gets an empty default.
func TestFlashWorkspaceLeasePlumbing(t *testing.T) {
	pipeline := GenerateTektonPipeline("test", "test-ns", nil)
	if !declaresEmptyDefault(pipeline.Spec.Params, "flash-workspace-lease") {
		t.Error("pipeline must declare flash-workspace-lease with an empty default")
	}
	binding, found := "", false
	for i := range pipeline.Spec.Tasks {
		if pipeline.Spec.Tasks[i].Name == "flash-image" {
			binding, found = taskParamBinding(&pipeline.Spec.Tasks[i], FlashWorkspaceLeaseParam)
		}
	}
	if !found || binding != "$(params.flash-workspace-lease)" {
		t.Errorf("flash-image workspace-lease-name binding = %q, present=%t", binding, found)
	}

	task := GenerateFlashTask("test-ns", nil)
	if !declaresEmptyDefault(task.Spec.Params, FlashWorkspaceLeaseParam) {
		t.Error("flash task must declare " + FlashWorkspaceLeaseParam + " with an empty default")
	}
	for _, env := range task.Spec.Steps[0].Env {
		if env.Name == "WORKSPACE_LEASE" {
			if env.Value != "$(params."+FlashWorkspaceLeaseParam+")" {
				t.Errorf("WORKSPACE_LEASE = %q", env.Value)
			}
			return
		}
	}
	t.Error("flash step has no WORKSPACE_LEASE")
}

func declaresEmptyDefault(params []tektonv1.ParamSpec, name string) bool {
	for _, param := range params {
		if param.Name == name {
			return param.Default != nil && param.Default.StringVal == ""
		}
	}
	return false
}

func TestFlashUsesRefreshedClientConfig(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "mounted-client.yaml")
	if err := os.WriteFile(source, []byte("expired-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "writable"), 0700); err != nil {
		t.Fatal(err)
	}
	setup := shellFunctions(t, flashImageScript, "export JMP_CLIENT_CONFIG=", "\nFLASH_CMD=")
	setup = strings.ReplaceAll(setup, "/tmp", filepath.Join(dir, "writable"))
	body := `
timeout() { shift; "$@"; }
jmp() {
    local config="${@: -1}"
    case "$1" in
        login)
            mkdir -p "$JMP_CLIENT_CONFIG_HOME/clients"
            printf 'refreshed-token\n' > "$JMP_CLIENT_CONFIG_HOME/clients/$(basename "$config" .yaml).yaml"
            ;;
        get) [[ "$(cat "$config")" == refreshed-token ]] ;;
        *) return 1 ;;
    esac
}
` + setup + `
jmp get leases --client-config "$JMP_CLIENT_CONFIG"
`
	cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", body)
	cmd.Env = append(os.Environ(), "JMP_CLIENT_CONFIG="+source)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("subsequent command did not use refreshed credentials: %v\n%s", err, out)
	}
	data, err := os.ReadFile(source)
	if err != nil || string(data) != "expired-token\n" {
		t.Fatalf("mounted credentials changed: %q, %v", data, err)
	}
}
