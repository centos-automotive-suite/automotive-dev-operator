/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package container

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/logstream"
)

const maxLogRetries = 24 // ~2 minutes at 5s intervals

// newLogsCmd creates the container logs subcommand
func newLogsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logs <build-name>",
		Short: "Follow logs of a container build",
		Long: `Follow the log output of an active or completed container build.

Use the build name printed by 'caib container build' to reconnect later.

Examples:
  # Follow logs of an active container build
  caib container logs my-build-20250101-120000`,
		Args: cobra.ExactArgs(1),
		Run:  runContainerLogs,
	}

	cmd.Flags().StringVar(&serverURL, "server", config.DefaultServer(), "REST API server base URL")
	cmd.Flags().StringVar(&authToken, "token", os.Getenv("CAIB_TOKEN"), "Bearer token for authentication")

	return cmd
}

// runContainerLogs handles the container logs command
func runContainerLogs(_ *cobra.Command, args []string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	name := args[0]

	if strings.TrimSpace(serverURL) == "" {
		handleError(fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')"))
	}

	// Verify the build exists and show current status
	status, err := getContainerBuildStatus(ctx, name)
	if err != nil {
		handleError(fmt.Errorf("failed to get container build: %w", err))
	}
	clilog.Infof("Build %s: %s - %s\n", name, status.Phase, status.Message)

	logTransport := &http.Transport{
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if insecureSkipTLS {
		logTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	logClient := &http.Client{
		Transport: logTransport,
	}
	caibcommon.GuardRedirects(logClient)

	if isContainerBuildTerminal(status.Phase) {
		// Build is finished — fetch logs once without follow mode (pods may have been GC'd)
		fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		streamState := &logstream.State{}
		if err := tryContainerLogStreaming(fetchCtx, logClient, name, streamState, false); err != nil {
			clilog.Infof("Could not retrieve logs (pods may have been cleaned up): %v\n", err)
		}
		return
	}

	// Build is still active — wait for logs to become available, then stream
	if status.Phase == phasePending || status.Phase == phaseUploading {
		clilog.Infoln("Waiting for build to start...")
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for status.Phase == phasePending || status.Phase == phaseUploading {
			<-ticker.C
			status, err = getContainerBuildStatus(ctx, name)
			if err != nil {
				continue
			}
			if isContainerBuildTerminal(status.Phase) {
				clilog.Infof("Build %s: %s - %s\n", name, status.Phase, status.Message)
				return
			}
		}
		clilog.Infof("Build %s: %s - %s\n", name, status.Phase, status.Message)
	}

	// Stream logs
	streamState := &logstream.State{}
	for {
		err := tryContainerLogStreaming(ctx, logClient, name, streamState, true)
		if streamState.Completed {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if err != nil && isNonRetryableLogError(err) {
			handleError(err)
		}
		// Stream ended (nil error with incomplete stream, or transient error) — retry
		streamState.RetryCount++
		if streamState.RetryCount > maxLogRetries {
			handleError(fmt.Errorf("log stream unavailable after %d retries", maxLogRetries))
		}
		time.Sleep(5 * time.Second)
	}
}

// isNonRetryableLogError returns true for errors that should not be retried.
func isNonRetryableLogError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "HTTP 401") ||
		strings.Contains(msg, "HTTP 403") ||
		strings.Contains(msg, "HTTP 404")
}

// tryContainerLogStreaming attempts to stream logs and returns error if it fails.
// When follow is true, the server keeps the connection open for live streaming.
func tryContainerLogStreaming(ctx context.Context, logClient *http.Client, name string, state *logstream.State, follow bool) error {
	logURL := buildContainerBuildLogURL(name, state.StartTime, follow)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, logURL, nil)
	if err != nil {
		return fmt.Errorf("creating log request: %w", err)
	}
	if token := strings.TrimSpace(authToken); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := logClient.Do(req)
	if err != nil {
		return fmt.Errorf("log request failed: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to close response body: %v\n", err)
		}
	}()

	if resp.StatusCode == http.StatusOK {
		state.LineHandler = func(line string) {
			if strings.Contains(line, "Build completed") || strings.Contains(line, "Build failed") {
				state.Completed = true
			}
		}
		return logstream.StreamLogs(logstream.LogWriter(), resp.Body, state)
	}

	return logstream.HandleLogStreamError(resp, state, maxLogRetries)
}

// buildContainerBuildLogURL builds the log streaming URL for container builds
func buildContainerBuildLogURL(buildName string, startTime time.Time, follow bool) string {
	logURL := strings.TrimRight(serverURL, "/") + "/v1/container-builds/" + url.PathEscape(buildName) + "/logs"
	if follow {
		logURL += "?follow=1"
	}
	if !startTime.IsZero() {
		sep := "?"
		if follow {
			sep = "&"
		}
		logURL += sep + "since=" + url.QueryEscape(startTime.Format(time.RFC3339))
	}
	return logURL
}
