package testcmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/registryauth"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/spf13/cobra"
)

// RunTest handles `caib image test`. Its error carries the verdict: exit code 1
// is for an image that Failed, and nothing else.
func (h *Handler) RunTest(cmd *cobra.Command, args []string) error {
	if _, err := caibcommon.ResolveOutputFormat(&h.opts.Output.Format); err != nil {
		return err
	}
	if caibcommon.IsStructuredFormat(&h.opts.Output.Format) {
		clilog.SetQuiet(true)
	}
	req, err := h.testRequest(cmd, args)
	if err != nil {
		return err
	}
	if req.RegistryCredentials, err = h.registryCredentials(cmd.Context(), req); err != nil {
		return err
	}
	var run *buildcontract.TestRun
	err = h.api(func(client *buildapiclient.Client) (err error) {
		ctx, cancel := context.WithTimeout(cmd.Context(), requestTimeout)
		defer cancel()
		run, err = client.CreateTestRun(ctx, req)
		return err
	})
	if err != nil {
		return err
	}
	clilog.Infof("Test run %s accepted for %s\n", run.Name, run.Image)
	if !h.opts.Output.Wait && !h.opts.Output.FollowLogs {
		return h.render(run, func() error {
			clilog.Infof("Follow it with: caib test-run logs %s\n", run.Name)
			return nil
		})
	}

	ctx, stop := untilInterrupted(cmd.Context())
	defer stop()
	if run, err = h.watchOrDetach(ctx, run.Name, h.opts.Output.FollowLogs); err != nil {
		return err
	}
	run = h.awaitRelease(ctx, run)
	if err := h.render(run, func() error {
		printOutcome(run)
		return nil
	}); err != nil {
		return err
	}
	return verdict(run)
}

// testRequest makes the request for a run from the command line, without the
// registry credentials.
func (h *Handler) testRequest(cmd *cobra.Command, args []string) (buildcontract.TestRunRequest, error) {
	test := h.opts.Test
	images := args
	var command []string
	if dash := cmd.ArgsLenAtDash(); dash >= 0 {
		images, command = args[:dash], args[dash:]
		if len(command) == 0 {
			return buildcontract.TestRunRequest{}, errors.New("there is no suite command after --")
		}
	}
	if len(images) > 1 {
		return buildcontract.TestRunRequest{}, fmt.Errorf("one image is expected, got %d; a suite command goes after --", len(images))
	}
	if (len(images) == 1) == (test.Build != "") {
		return buildcontract.TestRunRequest{}, errors.New("name one image to test: an OCI reference, a catalog image or --build <name>")
	}
	if test.NoFlash && test.LeaseName == "" {
		return buildcontract.TestRunRequest{}, errors.New("--no-flash tests what is already on a leased board, so it needs --lease")
	}
	suite, err := h.suite(command)
	if err != nil {
		return buildcontract.TestRunRequest{}, err
	}
	release, err := releasePolicy(test.ReleaseLease)
	if err != nil {
		return buildcontract.TestRunRequest{}, err
	}
	leaseTags, err := caibcommon.ValidateAndJoinLeaseTags(&test.LeaseTags)
	if err != nil {
		return buildcontract.TestRunRequest{}, err
	}
	jumpstarter, err := caibcommon.ResolveJumpstarterClient(strings.TrimSpace(test.JumpstarterClient))
	if err != nil {
		return buildcontract.TestRunRequest{}, err
	}
	clilog.Infof("Using Jumpstarter client %q (endpoint: %s)\n", jumpstarter.Name, jumpstarter.Endpoint)

	req := buildcontract.TestRunRequest{
		Name:             test.Name,
		Build:            test.Build,
		Target:           test.Target,
		ExporterSelector: test.ExporterSelector,
		FlashCmd:         test.FlashCmd,
		SkipFlash:        test.NoFlash,
		Suite:            suite,
		TimeoutMinutes:   test.TimeoutMinutes,
		ClientConfig:     base64.StdEncoding.EncodeToString(jumpstarter.Data),
		LeaseDuration:    test.LeaseDuration,
		LeaseName:        test.LeaseName,
		LeaseTags:        leaseTags,
		ReleaseLease:     release,
	}
	switch {
	case len(images) == 0:
	case caibcommon.IsCatalogName(images[0]):
		req.CatalogImage = images[0]
	default:
		req.ImageRef = images[0]
	}
	return req, nil
}

func (h *Handler) suite(command []string) (*api.TestSuite, error) {
	test := h.opts.Test
	git := api.TestSuiteGit{URL: test.SuiteURL, Revision: test.SuiteRef, Path: test.SuitePath, CredentialsSecretRef: test.SuiteSecret}
	if git == (api.TestSuiteGit{}) {
		if command == nil {
			return nil, nil
		}
		return &api.TestSuite{Command: command}, nil
	}
	if git.URL == "" {
		return nil, errors.New("--suite-ref, --suite-path and --suite-secret need --suite-url")
	}
	if command == nil {
		return nil, errors.New("--suite-url needs a suite command after --")
	}
	return &api.TestSuite{Git: &git, Command: command}, nil
}

func releasePolicy(value string) (api.LeaseReleasePolicy, error) {
	switch value {
	case "always":
		return api.ReleaseLeaseAlways, nil
	case "on-success":
		return api.ReleaseLeaseOnSuccess, nil
	case "never":
		return api.ReleaseLeaseNever, nil
	default:
		return "", fmt.Errorf("--release-lease must be always, on-success or never, not %q", value)
	}
}

// registryCredentials returns the user's credentials for the registry that the
// image is in, nil if there are none.
func (h *Handler) registryCredentials(ctx context.Context, req buildcontract.TestRunRequest) (*buildcontract.RegistryCredentials, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	ref := req.ImageRef
	var err error
	switch {
	case req.CatalogImage != "":
		err = h.api(func(client *buildapiclient.Client) error {
			image, err := client.GetCatalogImage(ctx, req.CatalogImage)
			if err == nil {
				ref = image.RegistryURL
			}
			return err
		})
	case req.Build != "":
		err = h.api(func(client *buildapiclient.Client) error {
			build, err := client.GetBuild(ctx, req.Build)
			if err == nil {
				ref = build.DiskImage
			}
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	registry, username, password := registryauth.ExtractRegistryCredentials(ref, "")
	return registryauth.ResolveRegistryCredentials(registry, username, password, h.opts.Registry.AuthFile)
}

func untilInterrupted(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

// watchOrDetach watches a run. The end of ctx stops the watching, not the run.
func (h *Handler) watchOrDetach(ctx context.Context, name string, followLogs bool) (*buildcontract.TestRun, error) {
	run, err := h.watch(ctx, name, followLogs)
	switch {
	case err == nil:
		return run, nil
	case ctx.Err() != nil:
		return nil, &caibcommon.ExitError{Code: 130, Err: fmt.Errorf(
			"no longer following test run %s, which goes on; resume with 'caib test-run logs %s' or stop it with 'caib test-run cancel %s'", name, name, name)}
	default:
		return nil, caibcommon.NewActionableError(fmt.Errorf("lost track of test run %s: %w", name, err), "caib test-run logs "+name)
	}
}

// printOutcome says what a finished run measured and what became of its board.
func printOutcome(run *buildcontract.TestRun) {
	if run.Phase == api.TestRunPassed {
		clilog.Infof("Test run %s passed\n", run.Name)
	}
	if run.Exporter != "" {
		clilog.Infof("Board: %s, boot time: %s\n", run.Exporter, bootTime(run.Measurements))
	}
	var times []string
	for _, step := range run.Steps {
		times = append(times, step.Name+" "+stepTime(step))
	}
	if len(times) > 0 {
		clilog.Infof("Time per step: %s\n", strings.Join(times, ", "))
	}
	if run.Lease == nil {
		return
	}
	switch run.Lease.State {
	case api.TestRunLeaseHeld:
		clilog.Infof("The board stays leased until the lease expires.\n  Connect: jmp shell --lease %s\n  Release: jmp delete leases %s\n", run.Lease.ID, run.Lease.ID)
	case api.TestRunLeaseReleasing:
		clilog.Infof("The board is still being released. Check it with: caib test-run show %s\n", run.Name)
	case api.TestRunLeaseReleased:
		clilog.Infof("The board was released.\n")
	case api.TestRunLeaseReleaseFailed:
		clilog.Warnf("the board stays leased until the lease expires: %s\n", run.Lease.Message)
		clilog.Infof("  Release: jmp delete leases %s\n", run.Lease.ID)
	}
}

// verdict returns nil for a run that Passed.
func verdict(run *buildcontract.TestRun) error {
	if run.Phase == api.TestRunPassed {
		return nil
	}
	err := caibcommon.NewActionableError(fmt.Errorf("test run %s: %s", run.Name, describePhase(run)), "caib test-run logs "+run.Name)
	if run.Phase == api.TestRunFailed {
		return &caibcommon.ExitError{Err: err, Code: 1}
	}
	return &caibcommon.ExitError{Err: err, Code: caibcommon.CannotTestExitCode}
}
