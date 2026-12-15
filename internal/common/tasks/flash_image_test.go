package tasks

import (
	"errors"
	"fmt"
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

// Flash by exporter name creates the lease with jmp create lease -n and only
// reuses a workspace lease that holds, or waits for, that exporter.
func TestFlashExporterNameSelection(t *testing.T) {
	const (
		noLeases    = `{"leases": []}`
		holdsTarget = `{"leases": [{"name": "lease-ws", "selector": "", "exporter_name": "rpi-5", "exporter": "rpi-5"}]}`
		waitsTarget = `{"leases": [{"name": "lease-ws", "selector": "", "exporter_name": "rpi-5", "exporter": ""}]}`
		holdsOther  = `{"leases": [{"name": "lease-ws", "selector": "board=rpi", "exporter_name": null, "exporter": "rpi-1"}]}`
		waitsOther  = `{"leases": [{"name": "lease-ws", "selector": "board=rpi", "exporter_name": null, "exporter": ""}]}`
	)
	for _, tc := range []struct {
		name, exporterName, exporterSelector, workspaceLease string
		leases                                               string
		wantCreate                                           string // %s is the client config path
		wantFlashLease, wantLog                              string
		wantReleaseHint                                      bool
		wantDeleted                                          []string
	}{
		{
			name: "exporter name alone creates a named lease", exporterName: "rpi-5", leases: noLeases,
			wantCreate:     "create lease --client-config %s -n rpi-5 --duration 03:00:00 -o name",
			wantFlashLease: "lease-new", wantDeleted: []string{"lease-new"},
		},
		{
			name: "exporter name with a selector is rejected", exporterName: "rpi-5", exporterSelector: "board=rpi", leases: noLeases,
			wantLog: "EXPORTER_SELECTOR and EXPORTER_NAME are mutually exclusive",
		},
		{
			name: "workspace lease holding the exporter is reused", exporterName: "rpi-5", workspaceLease: "lease-ws",
			leases: holdsTarget, wantFlashLease: "lease-ws", wantLog: "Reusing workspace lease: lease-ws",
		},
		{
			name: "workspace lease waiting for the exporter is reused", exporterName: "rpi-5", workspaceLease: "lease-ws",
			leases: waitsTarget, wantFlashLease: "lease-ws", wantLog: "Reusing workspace lease: lease-ws",
		},
		{
			name: "workspace lease holding another board is replaced", exporterName: "rpi-5", workspaceLease: "lease-ws",
			leases:         holdsOther,
			wantCreate:     "create lease --client-config %s -n rpi-5 --duration 03:00:00 -o name",
			wantFlashLease: "lease-new", wantLog: "its board rpi-1 is not the target exporter rpi-5",
			wantReleaseHint: true, wantDeleted: []string{"lease-new"},
		},
		{
			name: "workspace lease waiting for a selector is replaced", exporterName: "rpi-5", workspaceLease: "lease-ws",
			leases:         waitsOther,
			wantCreate:     "create lease --client-config %s -n rpi-5 --duration 03:00:00 -o name",
			wantFlashLease: "lease-new", wantLog: "does not wait for exporter rpi-5",
			wantReleaseHint: true, wantDeleted: []string{"lease-new"},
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
        get) printf '%s' "$ACTIVE_LEASES" ;;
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
				"EXPORTER_SELECTOR="+tc.exporterSelector,
				"EXPORTER_NAME="+tc.exporterName,
				"WORKSPACE_LEASE="+tc.workspaceLease,
				"ACTIVE_LEASES="+tc.leases,
			)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("flash succeeded, want failure\n%s", out)
			}
			calls := strings.Split(strings.TrimSpace(readFile(t, callsFile)), "\n")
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
			var wantCreates []string
			if tc.wantCreate != "" {
				wantCreates = []string{fmt.Sprintf(tc.wantCreate, clientConfig)}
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
			if got := strings.Contains(string(out), "release it with: jmp delete leases lease-ws"); got != tc.wantReleaseHint {
				t.Errorf("release hint shown: %t, want %t\n%s", got, tc.wantReleaseHint, out)
			}
		})
	}
}

// Without an exporter selector or name there is no device to lease.
func TestFlashRequiresExporterTarget(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(config, []byte("token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(flashImageScript, "JMP_CLIENT_CONFIG_HOME=/tmp", "JMP_CLIENT_CONFIG_HOME="+dir)
	body := `
emit_progress() { :; }
timeout() { shift; "$@"; }
jmp() { case "$1" in login) ;; *) return 1 ;; esac; }
` + script
	cmd := exec.Command("bash", "-c", body)
	cmd.Env = append(os.Environ(),
		"JMP_CLIENT_CONFIG="+config,
		"IMAGE_REF=registry/image:tag",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("flash without an exporter target succeeded\n%s", out)
	}
	if !strings.Contains(string(out), "one of EXPORTER_SELECTOR or EXPORTER_NAME is required") {
		t.Errorf("error does not name the requirement\n%s", out)
	}
}

// The pipeline hands the exporter name to the flash task, which leases that
// device with jmp create lease -n.
func TestFlashExporterNamePlumbing(t *testing.T) {
	pipeline := GenerateTektonPipeline("test", "test-ns", nil)
	if !declaresEmptyDefault(pipeline.Spec.Params, "flash-exporter-name") {
		t.Error("pipeline must declare flash-exporter-name with an empty default")
	}
	binding, found := "", false
	for i := range pipeline.Spec.Tasks {
		if pipeline.Spec.Tasks[i].Name != "flash-image" {
			continue
		}
		binding, found = taskParamBinding(&pipeline.Spec.Tasks[i], "exporter-name")
		// A named exporter leaves the selector empty, so the task must not be
		// gated on the selector.
		for _, when := range pipeline.Spec.Tasks[i].When {
			if strings.Contains(when.Input, "flash-exporter-selector") {
				t.Errorf("flash-image is gated on %q, which a named exporter leaves empty", when.Input)
			}
		}
	}
	if !found || binding != "$(params.flash-exporter-name)" {
		t.Errorf("flash-image exporter-name binding = %q, present=%t", binding, found)
	}

	task := GenerateFlashTask("test-ns", nil)
	if !declaresEmptyDefault(task.Spec.Params, "exporter-name") {
		t.Error("flash task must declare exporter-name with an empty default")
	}
	for _, env := range task.Spec.Steps[0].Env {
		if env.Name == "EXPORTER_NAME" {
			if env.Value != "$(params.exporter-name)" {
				t.Errorf("EXPORTER_NAME = %q", env.Value)
			}
			return
		}
	}
	t.Error("flash step has no EXPORTER_NAME")
}

// readFile returns the file's contents; a file that was never written, such
// as the jmp call log of a flash rejected before it ran jmp, reads as empty.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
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
