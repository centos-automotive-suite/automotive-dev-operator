package buildcmd

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/spf13/cobra"
)

func TestBuildActions(t *testing.T) {
	for _, tc := range []struct {
		command string
		run     func(*Handler, *cobra.Command, []string)
		request string
		output  string
	}{
		// The controller decides later how a cancelled build ends.
		{"cancel", (*Handler).RunCancel, "POST /v1/builds/my-build/cancel", "Cancellation of build \"my-build\" requested\n"},
		{"delete", (*Handler).RunDelete, "DELETE /v1/builds/my-build", "Build \"my-build\" deleted\n"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
			}))
			t.Cleanup(server.Close)
			h := NewHandler(Options{
				Connection:  &commandopts.Connection{ServerURL: server.URL, AuthToken: "token"},
				HandleError: func(err error) { t.Errorf("unexpected error: %v", err) },
			})

			output := captureStdout(t, func() { tc.run(h, nil, []string{"my-build"}) })

			if want := []string{tc.request}; !slices.Equal(requests, want) {
				t.Errorf("requests = %q, want %q", requests, want)
			}
			if output != tc.output {
				t.Errorf("output = %q, want %q", output, tc.output)
			}
		})
		t.Run(tc.command+" without a server", func(t *testing.T) {
			var got error
			h := NewHandler(Options{HandleError: func(err error) { got = err }})

			tc.run(h, nil, []string{"my-build"})

			actionable, ok := errors.AsType[*caibcommon.ActionableError](got)
			if !ok {
				t.Fatalf("error = %v, want one that suggests fixes", got)
			}
			if want := "caib image " + tc.command + " --server <server-url> my-build"; !slices.Contains(actionable.Fixes, want) {
				t.Errorf("suggested commands = %q, want %q among them", actionable.Fixes, want)
			}
		})
	}
}
