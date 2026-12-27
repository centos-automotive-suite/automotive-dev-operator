// Package testcmd provides the `caib image test` handler and the
// `caib test-run` commands.
package testcmd

import (
	"fmt"
	"strings"
	"sync"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// requestTimeout bounds each Build API request except log streams.
const requestTimeout = 40 * time.Second

// Options wires the commands to caller-owned state.
type Options struct {
	Connection *commandopts.Connection
	Output     *commandopts.Output
	Registry   *commandopts.Registry
	Test       *commandopts.Test
}

// Handler runs the commands.
type Handler struct {
	opts         Options
	pollInterval time.Duration
	// giveUpAfter is how long the Build API may be out of reach before watch
	// stops waiting for a run.
	giveUpAfter time.Duration
	// releaseWait is how long to wait for a finished run's board to be released.
	releaseWait time.Duration
	// apiLock guards the connection's token, which a request may renew.
	apiLock sync.Mutex
}

// NewHandler creates a handler.
func NewHandler(opts Options) *Handler {
	return &Handler{opts: opts, pollInterval: 5 * time.Second, giveUpAfter: 5 * time.Minute, releaseWait: 2 * time.Minute}
}

// api makes requests one at a time.
func (h *Handler) api(fn func(*buildapiclient.Client) error) error {
	h.apiLock.Lock()
	defer h.apiLock.Unlock()
	connection := h.opts.Connection
	server := strings.TrimSpace(connection.ServerURL)
	if server == "" {
		return caibcommon.ServerURLRequiredError("caib test-run list --server <server-url>")
	}
	return caibcommon.ExecuteWithReauth(server, &connection.AuthToken, connection.InsecureSkipTLS, fn)
}

// render prints data in the chosen format, using table for the table format.
func (h *Handler) render(data any, table func() error) error {
	format, err := caibcommon.ResolveOutputFormat(&h.opts.Output.Format)
	if err != nil {
		return err
	}
	caibcommon.RenderFormatted(format, data, table, func(renderErr error) { err = renderErr })
	return err
}

func describePhase(run *buildcontract.TestRun) string {
	if run.Message == "" {
		return string(run.Phase)
	}
	return fmt.Sprintf("%s - %s", run.Phase, run.Message)
}

// stepTime says how long a step took, or since when it has been running.
func stepTime(step api.TestRunStep) string {
	if step.CompletionTime == nil {
		return "since " + step.StartTime.UTC().Format(time.RFC3339)
	}
	return step.CompletionTime.Sub(step.StartTime.Time).Round(time.Second).String()
}

func bootTime(measurements *api.TestRunMeasurements) string {
	if measurements == nil || measurements.BootMillis == nil {
		return "-"
	}
	return fmt.Sprintf("%.1fs", float64(*measurements.BootMillis)/1000)
}
