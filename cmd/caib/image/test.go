package image

import (
	"os"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/spf13/cobra"
)

func newTestCmd(opts Options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "test [oci-registry-reference|catalog-image-name] [flags] [-- <suite command...>]",
		Short: "Test a disk image on a board",
		Long: `Flash a disk image to a board, boot it and record whether it works.

Every run checks that the image boots. A command after -- is the test suite,
which runs once the board is up. Arguments after -- are preserved literally.

A name without '/' is a CatalogImage. A value containing '/' is an OCI
reference. --build tests one of your ImageBuilds instead. The board is the one
the target maps to, and the target defaults to the one the image was built for.

The exit code is 0 if the image passed, 1 if it failed and 125 if it could not
be tested, for example because no board was free. git bisect run reads them the
same way. A suite reports 125 itself if it could not test the image.

Ctrl-C stops following a run without stopping it. Use caib test-run to resume,
inspect or cancel it.`,
		Example: `  # Check that an image boots
  caib image test quay.io/org/disk:v1 --target ride4_sa8775p_sx_r3

  # Run a suite from Git against a build
  caib image test --build my-os-build \
    --suite-url https://gitlab.com/org/os-tests --suite-ref v1.4 --suite-path smoke \
    -- pytest -x

  # Test a board that is already flashed and leased
  caib image test --build my-os-build --lease lease-abc123 --no-flash`,
		Annotations: map[string]string{caibcommon.BisectExitCodes: ""},
		RunE:        opts.RunTest,
	}
	test, flags := opts.Test, cmd.Flags()
	flags.StringVar(&opts.Connection.ServerURL, "server", config.DefaultServer(), "REST API server base URL")
	flags.StringVar(&opts.Connection.AuthToken, "token", os.Getenv("CAIB_TOKEN"), "Bearer token for authentication")
	flags.StringVarP(&test.Name, "name", "n", "", "name for the test run (auto-generated if omitted)")
	flags.StringVar(&test.Build, "build", "", "test the disk image of this ImageBuild")
	flags.StringVarP(&test.Target, "target", "t", "", "target platform for exporter lookup (default: the image's)")
	flags.StringVar(&test.ExporterSelector, "exporter", "", "direct exporter selector (alternative to --target)")
	flags.StringVar(&test.FlashCmd, "flash-cmd", "", "override flash command (default: from OperatorConfig target mapping)")
	flags.BoolVar(&test.NoFlash, "no-flash", false, "test what is already on the board of --lease")
	flags.StringVar(&test.SuiteURL, "suite-url", "", "HTTPS Git repository with the suite's files")
	flags.StringVar(&test.SuiteRef, "suite-ref", "", "branch, tag or commit of the suite (default: the remote HEAD)")
	flags.StringVar(&test.SuitePath, "suite-path", "", "directory in the repository to run the suite command in")
	flags.StringVar(&test.SuiteSecret, "suite-secret", "", "Secret with credentials for a private suite repository")
	flags.Int32Var(&test.TimeoutMinutes, "timeout", automotivev1alpha1.DefaultTestRunTimeoutMinutes, "timeout of the suite in minutes, not counting the wait for a board, flashing and booting")
	flags.StringVar(&test.JumpstarterClient, "client", "", "path to Jumpstarter client config file (auto-detected if omitted)")
	flags.StringVar(&test.LeaseDuration, "lease-duration", "", "device lease duration (HH:MM:SS; default: the operator's plus the limits of the boot check and the suite)")
	flags.StringVar(&test.LeaseName, "lease", "", "existing Jumpstarter lease to use, which the run does not release")
	flags.StringArrayVar(&test.LeaseTags, "lease-tag", []string{}, "tag for Jumpstarter lease (key=value, can be repeated)")
	flags.StringVar(&test.ReleaseLease, "release-lease", "on-success", "when to release the board: always, on-success (keep it if the image failed) or never")
	flags.StringVar(&opts.Registry.AuthFile, "registry-auth-file", "",
		"path to Docker/Podman auth file for OCI image pull authentication (takes precedence over env vars and auto-discovery)")
	flags.BoolVarP(&opts.Output.FollowLogs, "follow", "f", false, "follow the run's logs")
	flags.BoolVarP(&opts.Output.Wait, "wait", "w", true, "wait for the verdict")
	for _, flag := range []string{"lease-duration", "lease-tag", "release-lease"} {
		cmd.MarkFlagsMutuallyExclusive("lease", flag)
	}
	return cmd
}
