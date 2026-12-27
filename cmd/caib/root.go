package main

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/authcmd"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/catalog"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/container"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/image"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/workspace"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/version"
	"github.com/spf13/cobra"
)

var validOutputFormats = map[string]bool{
	"table": true,
	"json":  true,
	"yaml":  true,
	"yml":   true,
}

func fullVersion() string {
	v := version.String()
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return v + " (" + s.Value[:7] + ")"
			}
		}
	}
	return v
}

func newRootCmd() *cobra.Command {
	state := newRuntimeState()
	rootCmd := &cobra.Command{
		Use:           "caib",
		Short:         "Cloud Automotive Image Builder",
		Version:       fullVersion(),
		SilenceErrors: true, // main prints errors once, including actionable hints.
		SilenceUsage:  true, // Full flag listings belong in --help.
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			f := strings.ToLower(strings.TrimSpace(state.Output.Format))
			if !validOutputFormats[f] {
				return fmt.Errorf("invalid output format %q (supported: table, json, yaml)", state.Output.Format)
			}
			return nil
		},
	}

	rootCmd.InitDefaultVersionFlag()
	rootCmd.SetVersionTemplate("caib version: {{.Version}}\n")

	rootCmd.PersistentFlags().BoolVar(
		&state.Connection.InsecureSkipTLS,
		"insecure",
		envBool("CAIB_INSECURE"),
		"skip TLS certificate verification (insecure, for testing only; env: CAIB_INSECURE)",
	)
	var allowInsecureHTTP bool
	rootCmd.PersistentFlags().BoolVar(
		&allowInsecureHTTP,
		"allow-insecure-http",
		envBool(caibcommon.AllowInsecureHTTPEnv),
		"allow sending OIDC session or kubeconfig tokens to a non-loopback http:// server "+
			"(unencrypted; anyone on the network path can steal them; env: "+caibcommon.AllowInsecureHTTPEnv+")",
	)
	rootCmd.PersistentFlags().StringVar(
		&state.Output.Format,
		"output-format",
		"table",
		"output format: table, json, yaml",
	)
	rootCmd.PersistentFlags().BoolVarP(
		&state.Quiet,
		"quiet",
		"q",
		false,
		"suppress informational output (errors and structured data are still shown)",
	)

	cobra.OnInitialize(func() {
		clilog.SetQuiet(state.Quiet)
		// Set here rather than in PersistentPreRunE, which subcommands override.
		caibcommon.SetAllowInsecureHTTP(allowInsecureHTTP)
	})

	handlers := state.newHandlers()

	rootCmd.AddCommand(
		image.NewImageCmd(state.imageOptions(handlers)),
		newLoginCmd(&state.Connection.InsecureSkipTLS),
		newStatusCmd(&state.Connection.InsecureSkipTLS),
		container.NewContainerCmd(),
		catalog.NewCatalogCmd(),
		authcmd.NewAuthCmd(),
		workspace.NewWorkspaceCmd(&state.Output.Format),
	)
	rootCmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return fmt.Errorf("%w\nSee '%s --help' for usage", err, cmd.CommandPath())
	})
	addArgsHint(rootCmd)

	return rootCmd
}

// SilenceUsage removes Cobra's flag dump from argument errors, so give them the
// same pointer to --help that SetFlagErrorFunc adds to flag errors.
func addArgsHint(cmd *cobra.Command) {
	if validate := cmd.Args; validate != nil {
		cmd.Args = func(c *cobra.Command, args []string) error {
			if err := validate(c, args); err != nil {
				return fmt.Errorf("%w\nSee '%s --help' for usage", err, c.CommandPath())
			}
			return nil
		}
	}
	for _, child := range cmd.Commands() {
		addArgsHint(child)
	}
}

func newLoginCmd(insecure *bool) *cobra.Command {
	return &cobra.Command{
		Use:   "login [server-url]",
		Short: "Save server endpoint and authenticate for subsequent commands",
		Long: `Login saves the Build API server URL in XDG config (typically ~/.config/caib/cli.json) so you do not need
to pass --server or set CAIB_SERVER for later commands. If the server uses OIDC,
this command also performs authentication and caches the token.

If no URL is provided, the server endpoint is attempted to be derived from the current Jumpstarter
client config (~/.config/jumpstarter/clients/<alias>.yaml).

Examples:
  caib login https://build-api.my-cluster.example.com
  caib login # attempt to derive endpoint from Jumpstarter config (if available)`,
		Args: cobra.MaximumNArgs(1),
		Run:  func(cmd *cobra.Command, args []string) { runLogin(cmd, args, *insecure) },
	}
}
