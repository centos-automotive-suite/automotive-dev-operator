package testcmd

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/spf13/cobra"
)

// NewTestRunCmd creates the `caib test-run` command tree.
func (h *Handler) NewTestRunCmd() *cobra.Command {
	connection := h.opts.Connection
	cmd := &cobra.Command{
		Use:   "test-run",
		Short: "List, inspect, cancel or delete image tests",
		Long:  "Manage the test runs that caib image test starts.",
		PersistentPreRunE: func(*cobra.Command, []string) error {
			if strings.TrimSpace(connection.ServerURL) == "" {
				connection.ServerURL = config.DefaultServerWithDerive()
			}
			_, err := caibcommon.ResolveOutputFormat(&h.opts.Output.Format)
			return err
		},
	}
	cmd.PersistentFlags().StringVar(&connection.ServerURL, "server", config.DefaultServer(), "REST API server base URL")
	cmd.PersistentFlags().StringVar(&connection.AuthToken, "token", os.Getenv("CAIB_TOKEN"), "Bearer token for authentication")
	cmd.AddCommand(h.newListCmd(), h.newShowCmd(), h.newLogsCmd(),
		h.newActionCmd("cancel", "Cancel a test run and release the board it leased", "Cancellation of test run %s requested\n", (*buildapiclient.Client).CancelTestRun),
		h.newActionCmd("delete", "Delete a finished test run", "Test run %s deleted\n", (*buildapiclient.Client).DeleteTestRun))
	return cmd
}

func (h *Handler) newListCmd() *cobra.Command {
	var filter buildapiclient.TestRunFilter
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your test runs, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var runs []buildcontract.TestRun
			err := h.api(func(client *buildapiclient.Client) (err error) {
				ctx, cancel := context.WithTimeout(cmd.Context(), requestTimeout)
				defer cancel()
				runs, err = client.ListTestRuns(ctx, filter)
				return err
			})
			if err != nil {
				return err
			}
			return h.render(runs, func() error { return printTestRuns(runs) })
		},
	}
	cmd.Flags().BoolVar(&filter.AllUsers, "all", false, "list test runs from all users")
	cmd.Flags().StringVar(&filter.Build, "build", "", "only runs that tested this ImageBuild")
	cmd.Flags().StringVar(&filter.Digest, "digest", "", "only runs that tested this image digest (sha256:...)")
	cmd.Flags().StringVarP(&filter.Target, "target", "t", "", "only runs for this target")
	return cmd
}

func (h *Handler) newShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Show a test run",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			run, err := h.getTestRun(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return h.render(run, func() error { return printTestRun(run) })
		},
	}
}

func (h *Handler) newLogsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logs <name>",
		Short: "Print a test run's logs, following them until it has finished",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := untilInterrupted(cmd.Context())
			defer stop()
			run, err := h.watchOrDetach(ctx, args[0], true)
			if err != nil {
				return err
			}
			clilog.Infof("Test run %s: %s\n", run.Name, describePhase(run))
			return nil
		},
	}
}

func (h *Handler) newActionCmd(name, short, done string, action func(*buildapiclient.Client, context.Context, string) error) *cobra.Command {
	return &cobra.Command{
		Use:   name + " <name>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			err := h.api(func(client *buildapiclient.Client) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), requestTimeout)
				defer cancel()
				return action(client, ctx, args[0])
			})
			if err != nil {
				return err
			}
			clilog.Infof(done, args[0])
			return nil
		},
	}
}

func printTestRuns(runs []buildcontract.TestRun) error {
	if len(runs) == 0 {
		fmt.Println("No test runs found")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "NAME\tPHASE\tTARGET\tBOARD\tBOOT\tAGE\tREQUESTED BY\tIMAGE"); err != nil {
		return err
	}
	for _, run := range runs {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", run.Name, run.Phase, cmp.Or(run.Target, "-"), cmp.Or(run.Exporter, "-"),
			bootTime(run.Measurements), caibcommon.FormatAge(run.CreatedAt), run.RequestedBy, run.Image); err != nil {
			return err
		}
	}
	return w.Flush()
}

func printTestRun(run *buildcontract.TestRun) error {
	rows := [][2]string{
		{"Name", run.Name},
		{"Phase", string(run.Phase)},
		{"Message", run.Message},
		{"Requested By", run.RequestedBy},
		{"Image", run.Image},
		{"Build", run.Build},
		{"Target", run.Target},
		{"Board", run.Exporter},
		{"Boot Time", bootTime(run.Measurements)},
	}
	if run.SkipFlash {
		rows = append(rows, [2]string{"Flashed", "no, the board kept what was on it"})
	}
	if suite := run.Suite; suite != nil {
		rows = append(rows, [2]string{"Suite", strings.Join(suite.Command, " ")})
		if git := suite.Git; git != nil {
			rows = append(rows, [2]string{"Suite Source", git.URL}, [2]string{"Suite Path", git.Path},
				[2]string{"Suite Revision", git.Revision}, [2]string{"Suite Commit", run.SuiteCommit})
		}
	}
	if lease := run.Lease; lease != nil {
		state := string(lease.State)
		if lease.Message != "" {
			state += ": " + lease.Message
		}
		rows = append(rows, [2]string{"Lease", fmt.Sprintf("%s (%s)", lease.ID, state)})
	}
	for _, step := range run.Steps {
		rows = append(rows, [2]string{"Step " + step.Name, stepTime(step)})
	}
	rows = append(rows, [2]string{"Created", run.CreatedAt}, [2]string{"Started", run.StartTime}, [2]string{"Completed", run.CompletionTime})

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "%s\t%s\n", row[0], cmp.Or(row[1], "-")); err != nil {
			return err
		}
	}
	return w.Flush()
}
