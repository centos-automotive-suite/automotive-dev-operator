package querycmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"gopkg.in/yaml.v3"
)

const (
	testFormatJSON  = "json"
	testFormatYAML  = "yaml"
	testFormatTable = "table"
)

func sampleItems() []buildcontract.BuildListItem {
	return []buildcontract.BuildListItem{
		{
			Name:           "build-1",
			Phase:          "Succeeded",
			Notification:   &buildcontract.NotificationStatus{State: api.DeliveryDelivered, Attempts: 1},
			RequestedBy:    "alice",
			CreatedAt:      "2025-01-01T00:00:00Z",
			ContainerImage: "quay.io/org/img:v1",
		},
		{
			Name:      "build-2",
			Phase:     "Running",
			CreatedAt: "2025-06-01T12:00:00Z",
			DiskImage: "quay.io/org/disk:v2",
		},
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	fn()

	_ = w.Close()
	os.Stdout = old

	buf := make([]byte, 64*1024)
	n, _ := r.Read(buf)
	return string(buf[:n])
}

func TestPrintBuildList_Table(t *testing.T) {
	items := sampleItems()
	out := captureStdout(t, func() {
		_ = printBuildList(items)
	})

	if !strings.Contains(out, "NAME") || !strings.Contains(out, "STATUS") {
		t.Errorf("expected table header, got: %s", out)
	}
	if !strings.Contains(out, "build-1") || !strings.Contains(out, "build-2") {
		t.Errorf("expected both build names in output, got: %s", out)
	}
	if !strings.Contains(out, "alice") {
		t.Errorf("expected requestedBy in output, got: %s", out)
	}
	if !strings.Contains(out, "NOTIFICATION") || !strings.Contains(out, "Delivered") {
		t.Errorf("expected notification state in output, got: %s", out)
	}
}

func TestPrintBuildList_DiskImagePreferred(t *testing.T) {
	items := sampleItems()
	out := captureStdout(t, func() {
		_ = printBuildList(items)
	})

	// build-2 has DiskImage set — it should appear instead of ContainerImage
	if !strings.Contains(out, "quay.io/org/disk:v2") {
		t.Errorf("expected disk image artifact for build-2, got: %s", out)
	}
}

func TestFormatOutputJSON_List(t *testing.T) {
	format := testFormatJSON
	items := sampleItems()

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderList(format, items)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	var parsed []buildcontract.BuildListItem
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, out)
	}
	if len(parsed) != 2 {
		t.Errorf("expected 2 items, got %d", len(parsed))
	}
	if parsed[0].Name != "build-1" {
		t.Errorf("expected first item name build-1, got %s", parsed[0].Name)
	}
}

func TestFormatOutputYAML_List(t *testing.T) {
	format := testFormatYAML
	items := sampleItems()

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderList(format, items)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	var parsed []map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("output is not valid YAML: %v\noutput: %s", err, out)
	}
	if len(parsed) != 2 {
		t.Errorf("expected 2 items, got %d", len(parsed))
	}
}

func TestFormatOutputTable_List(t *testing.T) {
	format := testFormatTable
	items := sampleItems()

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderList(format, items)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	if !strings.Contains(out, "NAME") {
		t.Errorf("expected table header, got: %s", out)
	}
}

func TestFormatOutputNil_DefaultsToTable(t *testing.T) {
	items := sampleItems()

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: ""}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderList(testFormatTable, items)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	if !strings.Contains(out, "NAME") {
		t.Errorf("expected table output when format is nil, got: %s", out)
	}
}

func TestFormatOutputInvalid_ReturnsError(t *testing.T) {
	format := "csv"
	items := sampleItems()

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	captureStdout(t, func() {
		h.renderList(format, items)
	})

	if lastErr == nil {
		t.Fatal("expected error for invalid format")
	}
	if !strings.Contains(lastErr.Error(), "csv") {
		t.Errorf("expected error to mention the invalid format, got: %v", lastErr)
	}
}

func TestFormatOutputJSON_Show(t *testing.T) {
	format := testFormatJSON
	resp := &buildcontract.BuildResponse{
		Name:  "test-build",
		Phase: "Succeeded",
	}

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderShow(format, resp)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	var parsed buildcontract.BuildResponse
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, out)
	}
	if parsed.Name != "test-build" {
		t.Errorf("expected name test-build, got %s", parsed.Name)
	}
}

func TestFormatOutputYAML_Show(t *testing.T) {
	format := testFormatYAML
	resp := &buildcontract.BuildResponse{
		Name:  "test-build",
		Phase: "Succeeded",
	}

	var lastErr error
	h := NewHandler(Options{Output: &commandopts.Output{Format: format}, HandleError: func(err error) { lastErr = err }})

	out := captureStdout(t, func() {
		h.renderShow(format, resp)
	})

	if lastErr != nil {
		t.Fatalf("unexpected error: %v", lastErr)
	}

	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("output is not valid YAML: %v\noutput: %s", err, out)
	}
	if parsed["name"] != "test-build" {
		t.Errorf("expected name test-build, got %v", parsed["name"])
	}
}

func TestPrintBuildDetails_TraceID(t *testing.T) {
	resp := &buildcontract.BuildResponse{
		Name:    "test-build",
		Phase:   "Succeeded",
		TraceID: "a39035cd440a23aaf86986f35d468674",
	}

	out := captureStdout(t, func() {
		_ = printBuildDetails(resp)
	})

	if !strings.Contains(out, "Trace ID") {
		t.Errorf("expected 'Trace ID' label in output, got: %s", out)
	}
	if !strings.Contains(out, "a39035cd440a23aaf86986f35d468674") {
		t.Errorf("expected trace ID value in output, got: %s", out)
	}
}

func TestPrintBuildDetails_ArchitectureSource(t *testing.T) {
	resp := &buildcontract.BuildResponse{
		Name: "git-build", Phase: "Completed", ArchitectureSource: "client-fallback",
		Parameters: &buildcontract.BuildParameters{Architecture: "amd64"},
	}
	out := captureStdout(t, func() { _ = printBuildDetails(resp) })
	for _, want := range []string{"Architecture", "amd64", "Architecture Source", "client-fallback"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in show output: %s", want, out)
		}
	}
}

func TestPrintBuildDetails_NotificationFailure(t *testing.T) {
	resp := &buildcontract.BuildResponse{
		Name: "test-build", Phase: "Completed", ExternalID: "pipeline-42",
		Notification: &buildcontract.NotificationStatus{State: api.DeliveryFailed, Attempts: 3, LastError: "receiver rejected request"},
	}
	out := captureStdout(t, func() { _ = printBuildDetails(resp) })
	for _, want := range []string{"External ID", "pipeline-42", "Notification", "Failed", "Notification Attempts", "3", "Notification Error", "receiver rejected request"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in output: %s", want, out)
		}
	}
}

func TestPrintBuildDetails_TraceIDEmpty(t *testing.T) {
	resp := &buildcontract.BuildResponse{
		Name:  "test-build",
		Phase: "Running",
	}

	out := captureStdout(t, func() {
		_ = printBuildDetails(resp)
	})

	if !regexp.MustCompile(`(?m)^Trace ID\s+-$`).MatchString(out) {
		t.Errorf("expected Trace ID row to render a dash, got: %s", out)
	}
}

func TestValueOrDash(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"hello", "hello"},
		{"", "-"},
		{"  ", "-"},
	}
	for _, tt := range tests {
		got := valueOrDash(tt.input)
		if got != tt.want {
			t.Errorf("valueOrDash(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestRunListAsksForAllUsersBuilds(t *testing.T) {
	for _, allUsers := range []bool{false, true} {
		t.Run(strconv.FormatBool(allUsers), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			var query string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query = r.URL.RawQuery
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`[]`))
			}))
			t.Cleanup(server.Close)
			h := NewHandler(Options{
				Connection:  &commandopts.Connection{ServerURL: server.URL, AuthToken: "token"},
				List:        &commandopts.List{AllUsers: allUsers},
				HandleError: func(err error) { t.Error(err) },
			})

			captureStdout(t, func() { h.RunList(nil, nil) })

			if want := "all=" + strconv.FormatBool(allUsers); query != want {
				t.Fatalf("query = %q, want %q", query, want)
			}
		})
	}
}

// An empty list of your own builds says how to see everyone's, so that it
// isn't read as builds having gone missing.
func TestEmptyListPointsToAllUsers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		allUsers bool
		want     string
	}{
		{name: "own builds", want: "No ImageBuilds found for your user. Use --all to list builds from all users.\n"},
		{name: "all users", allUsers: true, want: "No ImageBuilds found\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(Options{
				Output:      &commandopts.Output{Format: testFormatTable},
				List:        &commandopts.List{AllUsers: tc.allUsers},
				HandleError: func(err error) { t.Error(err) },
			})

			out := captureStdout(t, func() { h.renderList(testFormatTable, nil) })

			if out != tc.want {
				t.Fatalf("output = %q, want %q", out, tc.want)
			}
		})
	}
}

// `caib image show` labels the selector and the exporter name separately.
func TestPrintBuildDetailsShowsTheExporter(t *testing.T) {
	st := &buildcontract.BuildResponse{
		Name: "flash-build", Phase: "Completed",
		Jumpstarter: &buildcontract.JumpstarterInfo{
			Available: true, ExporterName: "rpi-5", ExporterSelector: "model=board", FlashCmd: "j storage flash", LeaseID: "lease-1",
		},
	}

	out := captureStdout(t, func() {
		if err := printBuildDetails(st); err != nil {
			t.Fatal(err)
		}
	})

	for _, want := range []string{
		"Jumpstarter Exporter Selector  model=board",
		"Jumpstarter Exporter Name      rpi-5",
		"Jumpstarter Lease ID           lease-1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Jumpstarter Exporter  ") {
		t.Errorf("the selector row still has the old label:\n%s", out)
	}
}
