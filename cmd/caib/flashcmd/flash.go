// Package flashcmd provides the `caib image flash` command handler.
package flashcmd

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/logstream"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/registryauth"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/registryutil"
	"github.com/spf13/cobra"
)

const (
	phaseCancelled = "Cancelled"
	phaseCompleted = "Completed"
	phaseFailed    = "Failed"
	phasePending   = "Pending"
	phaseRunning   = "Running"
	maxLogRetries  = 24
)

// Options wires flash command handlers to caller-owned state and dependencies.
type Options struct {
	Connection       *commandopts.Connection
	Output           *commandopts.Output
	Callback         *commandopts.Callback
	Flash            *commandopts.Flash
	Registry         *commandopts.Registry
	Build            *commandopts.Build
	HandleError      func(error)
	AnnotationReader func(imageRef string) (map[string]string, error)
}

// Handler implements flash-related Cobra run functions.
type Handler struct {
	opts Options
}

// NewHandler creates a flash command handler.
func (o Options) withDefaults() Options {
	if o.Connection == nil {
		o.Connection = &commandopts.Connection{}
	}
	if o.Output == nil {
		o.Output = &commandopts.Output{}
	}
	if o.Callback == nil {
		o.Callback = &commandopts.Callback{}
	}
	if o.Flash == nil {
		o.Flash = &commandopts.Flash{}
	}
	if o.Registry == nil {
		o.Registry = &commandopts.Registry{}
	}
	if o.Build == nil {
		o.Build = &commandopts.Build{}
	}
	return o
}

func NewHandler(opts Options) *Handler {
	return &Handler{opts: opts.withDefaults()}
}

func (h *Handler) handleError(err error) {
	if h != nil && h.opts.HandleError != nil {
		h.opts.HandleError(err)
		return
	}
	fmt.Fprintln(os.Stderr, caibcommon.FormatError(err))
	os.Exit(1)
}

// manifestReadTimeout bounds the best-effort read of the image manifest that
// detects the target before a flash is submitted. A registry that accepts the
// connection and then stalls would otherwise block the command until it is
// interrupted. A timeout is handled like any other failed read: caib warns and
// goes on without the detected target.
var manifestReadTimeout = 30 * time.Second

func (h *Handler) resolveTargetFromAnnotations(imageRef string) (string, error) {
	var annotations map[string]string
	var err error

	if h.opts.AnnotationReader != nil {
		annotations, err = h.opts.AnnotationReader(imageRef)
	} else {
		insecure := h.opts.Connection.InsecureSkipTLS
		authFile := ""
		if h.opts.Registry.AuthFile != "" {
			authFile = h.opts.Registry.AuthFile
		}
		sysCtx := caibcommon.NewRegistrySystemContext(imageRef, insecure, authFile)
		ctx, cancel := context.WithTimeout(context.Background(), manifestReadTimeout)
		defer cancel()
		annotations, _, err = caibcommon.ReadManifestAnnotations(ctx, imageRef, sysCtx)
	}

	if err != nil {
		return "", err
	}
	return annotations[oci.Get().AnnotationKey("target")], nil
}

// detectTarget fills the target when --target is not given. The target is
// wanted even with --exporter or --exporter-name: its mapping supplies the
// flash command and the selector Jumpstarter checks a named exporter against.
// A catalog image carries its targets, so a single target is taken from it
// without reading the manifest. Without a target it is an error only when no
// exporter is selected either, since then there is no device to lease.
func (h *Handler) detectTarget(req *buildcontract.FlashRequest, imageRef string, catalogTargets []string) error {
	if strings.TrimSpace(h.opts.Build.Target) != "" {
		return nil
	}
	if len(catalogTargets) == 1 {
		h.setFlashTarget(req, catalogTargets[0])
		clilog.Infof("Using target %s from the catalog image\n", catalogTargets[0])
		return nil
	}
	detected, err := h.resolveTargetFromAnnotations(imageRef)
	if err != nil {
		clilog.Warnf("Could not read image manifest for target auto-detection: %v\n", err)
	}
	if detected != "" {
		h.setFlashTarget(req, detected)
		clilog.Infof("Auto-detected target from image annotations: %s\n", detected)
		return nil
	}
	if strings.TrimSpace(h.opts.Flash.ExporterSelector) == "" && strings.TrimSpace(h.opts.Flash.ExporterName) == "" {
		return fmt.Errorf("one of --target, --exporter or --exporter-name is required (target auto-detection from image annotations failed or annotation not present)")
	}
	return nil
}

func (h *Handler) setFlashTarget(req *buildcontract.FlashRequest, target string) {
	h.opts.Build.Target = target
	req.Target = target
}

func (h *Handler) applyWaitFollowDefaults(cmd *cobra.Command, defaultWait, defaultFollow bool) {
	if caibcommon.IsStructuredFormat(&h.opts.Output.Format) {
		clilog.SetQuiet(true)
	}
	if !cmd.Flags().Changed("wait") {
		h.opts.Output.Wait = defaultWait
	}
	if !cmd.Flags().Changed("follow") {
		h.opts.Output.FollowLogs = defaultFollow
	}
}

// RunFlash handles the standalone `caib image flash` command.
func (h *Handler) RunFlash(cmd *cobra.Command, args []string) {
	h.applyWaitFollowDefaults(cmd, true, false)

	ctx := context.Background()
	arg := args[0]
	server := strings.TrimSpace(h.opts.Connection.ServerURL)

	if server == "" {
		h.handleError(fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')"))
		return
	}

	if err := caibcommon.ValidateFlashLeaseTarget(h.opts.Flash.LeaseName, h.opts.Flash.ExporterName); err != nil {
		h.handleError(err)
		return
	}

	api, err := caibcommon.CreateBuildAPIClient(server, &h.opts.Connection.AuthToken, h.opts.Connection.InsecureSkipTLS)
	if err != nil {
		h.handleError(err)
		return
	}

	externalID, callbackURL, callbackSecretFile := "", "", ""
	if h.opts.Callback.ExternalID != "" {
		externalID = h.opts.Callback.ExternalID
	}
	if h.opts.Callback.URL != "" {
		callbackURL = h.opts.Callback.URL
	}
	if h.opts.Callback.SecretFile != "" {
		callbackSecretFile = h.opts.Callback.SecretFile
	}
	req := buildcontract.FlashRequest{
		ExternalID:       externalID,
		Name:             h.opts.Flash.Name,
		Target:           h.opts.Build.Target,
		ExporterSelector: h.opts.Flash.ExporterSelector,
		ExporterName:     h.opts.Flash.ExporterName,
		LeaseName:        h.opts.Flash.LeaseName,
		FlashCmd:         h.opts.Flash.Cmd,
	}
	callback, err := caibcommon.LoadBuildCallback(callbackURL, callbackSecretFile)
	if err != nil {
		h.handleError(err)
		return
	}
	req.Callback = callback

	imageRef := arg
	var catalogTargets []string
	if isCatalogName(arg) {
		req.CatalogImage = arg
		img, getErr := api.GetCatalogImage(ctx, arg)
		if getErr != nil {
			h.handleError(getErr)
			return
		}
		if img.Phase != "Available" {
			h.handleError(fmt.Errorf("catalog image %q is not Available (phase: %s)", arg, img.Phase))
			return
		}
		if img.RegistryURL == "" {
			h.handleError(fmt.Errorf("catalog image %q has no registry URL", arg))
			return
		}
		for _, target := range img.Targets {
			if target.Name != "" {
				catalogTargets = append(catalogTargets, target.Name)
			}
		}
		imageRef = registryutil.PinDigest(img.RegistryURL, img.Digest)
		clilog.Infof("Using catalog image %s (%s)\n", arg, imageRef)
	} else {
		req.ImageRef = arg
	}

	// Resolve Jumpstarter client config (explicit path or auto-detect)
	clientInfo, err := caibcommon.ResolveJumpstarterClient(strings.TrimSpace(h.opts.Flash.JumpstarterClient))
	if err != nil {
		h.handleError(err)
		return
	}
	clilog.Infof("Using Jumpstarter client %q (endpoint: %s)\n", clientInfo.Name, clientInfo.Endpoint)

	if err := h.detectTarget(&req, imageRef, catalogTargets); err != nil {
		h.handleError(err)
		return
	}

	// Validate mutual exclusivity of --lease and --lease-duration
	if h.opts.Flash.LeaseName != "" && cmd.Flags().Changed("lease-duration") {
		h.handleError(fmt.Errorf("--lease and --lease-duration are mutually exclusive"))
		return
	}

	clientConfigB64 := base64.StdEncoding.EncodeToString(clientInfo.Data)

	leaseTags, err := caibcommon.ValidateAndJoinLeaseTags(&h.opts.Flash.LeaseTags)
	if err != nil {
		h.handleError(err)
		return
	}

	req.ClientConfig = clientConfigB64
	req.LeaseTags = leaseTags
	if req.LeaseName == "" {
		req.LeaseDuration = h.opts.Flash.LeaseDuration
	}

	// Resolve OCI registry credentials for the flash image
	authFile := ""
	if h.opts.Registry.AuthFile != "" {
		authFile = h.opts.Registry.AuthFile
	}
	registryURL, registryUsername, registryPassword := registryauth.ExtractRegistryCredentials(imageRef, "")
	registryCreds, credErr := registryauth.ResolveRegistryCredentials(
		registryURL, registryUsername, registryPassword, authFile,
	)
	if credErr != nil {
		h.handleError(fmt.Errorf("failed to resolve registry credentials: %w", credErr))
		return
	}
	req.RegistryCredentials = registryCreds

	resp, err := api.CreateFlash(ctx, req)
	if err != nil {
		h.handleError(err)
		return
	}
	clilog.Infof("Flash job %s accepted: %s - %s\n", resp.Name, resp.Phase, resp.Message)

	var operationErr error
	if h.opts.Output.Wait || h.opts.Output.FollowLogs {
		resp, operationErr = h.waitForFlashCompletion(ctx, api, resp.Name)
		if resp == nil {
			if operationErr != nil {
				h.handleError(operationErr)
			}
			return
		}
	}
	h.finishFlash(resp, operationErr)
}

func (h *Handler) finishFlash(resp *buildcontract.FlashResponse, operationErr error) {
	if caibcommon.IsStructuredFormat(&h.opts.Output.Format) {
		format, formatErr := caibcommon.ResolveOutputFormat(&h.opts.Output.Format)
		if formatErr != nil {
			h.handleError(formatErr)
			return
		}
		caibcommon.RenderFormatted(format, resp, nil, h.handleError)
	}
	if operationErr != nil {
		h.handleError(operationErr)
	}
}

// isCatalogName reports whether ref is a CatalogImage name rather than an OCI
// image reference. Kubernetes object names are RFC 1123 labels and cannot
// contain "/", while registry refs always include at least one "/" (e.g.
// quay.io/org/image:tag or localhost/image@sha256:...).
func isCatalogName(ref string) bool {
	return !strings.Contains(ref, "/")
}

// parseLeaseDuration converts HH:MM:SS format to time.Duration.
func parseLeaseDuration(duration string) (time.Duration, error) {
	parts := strings.Split(duration, ":")
	if len(parts) != 3 {
		return 0, fmt.Errorf("invalid lease duration %q: expected HH:MM:SS", duration)
	}

	hours, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration hours %q", parts[0])
	}
	mins, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration minutes %q", parts[1])
	}
	secs, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0, fmt.Errorf("invalid lease duration seconds %q", parts[2])
	}
	if hours < 0 || hours > 8760 || mins < 0 || mins >= 60 || secs < 0 || secs >= 60 {
		return 0, fmt.Errorf("invalid lease duration values %q", duration)
	}

	return time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second, nil
}

// waitForFlashCompletion waits for a flash job to complete, optionally streaming logs.
func (h *Handler) waitForFlashCompletion(ctx context.Context, _ *buildapiclient.Client, name string) (*buildcontract.FlashResponse, error) {
	clilog.Infoln("Waiting for flash to complete...")

	var timeoutDuration time.Duration
	if h.opts.Flash.LeaseName != "" {
		// Using an existing lease; use a generous default timeout
		timeoutDuration = 4*time.Hour + 10*time.Minute
	} else {
		leaseDuration, err := parseLeaseDuration(h.opts.Flash.LeaseDuration)
		if err != nil {
			return nil, fmt.Errorf("invalid lease duration: %w", err)
		}
		timeoutDuration = leaseDuration + 10*time.Minute
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, timeoutDuration)
	defer cancel()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	var lastPhase, lastMessage string
	pendingWarningShown := false

	flashLogTransport := &http.Transport{
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       2 * time.Minute,
	}
	if h.opts.Connection.InsecureSkipTLS {
		flashLogTransport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		}
	}
	logClient := &http.Client{Transport: flashLogTransport}
	streamState := &logstream.State{}

	for {
		select {
		case <-timeoutCtx.Done():
			return nil, fmt.Errorf("timed out waiting for flash")
		case <-ticker.C:
			reqCtx, cancelReq := context.WithTimeout(timeoutCtx, 2*time.Minute)
			var st *buildcontract.FlashResponse
			err := caibcommon.ExecuteWithReauth(h.opts.Connection.ServerURL, &h.opts.Connection.AuthToken, h.opts.Connection.InsecureSkipTLS, func(api *buildapiclient.Client) error {
				var getErr error
				st, getErr = api.GetFlash(reqCtx, name)
				return getErr
			})
			cancelReq()
			if err != nil {
				fmt.Fprintf(os.Stderr, "status check failed: %v\n", err)
				continue
			}

			if !streamState.Active && (st.Phase != lastPhase || st.Message != lastMessage) {
				clilog.Infof("status: %s - %s\n", st.Phase, st.Message)
				lastPhase = st.Phase
				lastMessage = st.Message
			}

			if st.Phase == phaseCompleted {
				if st.LeaseID != "" {
					clilog.Infof("Flash completed successfully! Lease: %s\n", st.LeaseID)
					clilog.Infof("Connect with: jmp shell --lease %s\n", st.LeaseID)
				} else {
					clilog.Infoln("Flash completed successfully!")
				}
				return st, nil
			}
			if st.Phase == phaseFailed {
				return st, fmt.Errorf("flash failed: %s", st.Message)
			}
			if st.Phase == phaseCancelled {
				return st, fmt.Errorf("flash cancelled: %s", st.Message)
			}

			if !h.opts.Output.FollowLogs || streamState.Active || !streamState.CanRetry(maxLogRetries) {
				continue
			}

			if st.Phase == phasePending {
				streamState.Reset()
				if !pendingWarningShown {
					clilog.Infoln("Waiting for flash to start before streaming logs...")
					pendingWarningShown = true
				}
				continue
			}

			if st.Phase == phaseRunning {
				if streamState.RetryCount == 0 {
					clilog.Infoln("Flash is running. Attempting to stream logs...")
					pendingWarningShown = false
				}
				if err := h.tryFlashLogStreaming(timeoutCtx, logClient, name, streamState); err != nil {
					streamState.RetryCount++
				}
			}
		}
	}
}

func (h *Handler) tryFlashLogStreaming(ctx context.Context, logClient *http.Client, name string, state *logstream.State) error {
	logURL := strings.TrimRight(strings.TrimSpace(h.opts.Connection.ServerURL), "/") + "/v1/flash/" + url.PathEscape(name) + "/logs?follow=1"
	if !state.StartTime.IsZero() {
		logURL += "&since=" + url.QueryEscape(state.StartTime.Format(time.RFC3339))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, logURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create log request: %w", err)
	}
	if t := strings.TrimSpace(h.opts.Connection.AuthToken); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}

	resp, err := logClient.Do(req)
	if err != nil {
		return fmt.Errorf("log request failed: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to close response body: %v\n", closeErr)
		}
	}()

	if resp.StatusCode == http.StatusOK {
		return logstream.StreamLogs(logstream.LogWriter(), resp.Body, state)
	}
	return logstream.HandleLogStreamError(resp, state, maxLogRetries)
}
