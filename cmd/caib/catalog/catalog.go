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

package catalog

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"

	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/spf13/cobra"
)

const (
	outputFormatTable = "table"
	outputFormatJSON  = "json"
	outputFormatYAML  = "yaml"
	outputFormatYML   = "yml"
)

var (
	serverURL string
	authToken string
)

// NewCatalogCmd creates the catalog command with subcommands
func NewCatalogCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "catalog",
		Short: "Manage the automotive OS image catalog",
		Long:  `Commands for browsing, publishing, and managing images in the catalog.`,
	}

	// Add subcommands
	cmd.AddCommand(newListCmd())
	cmd.AddCommand(newGetCmd())
	cmd.AddCommand(newPublishCmd())
	cmd.AddCommand(newAddCmd())
	cmd.AddCommand(newRemoveCmd())
	cmd.AddCommand(newVerifyCmd())

	return cmd
}

// addCommonFlags adds common flags to catalog subcommands
func addCommonFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&serverURL, "server", "", "REST API server base URL (env: CAIB_SERVER)")
	cmd.Flags().StringVar(&authToken, "token", "", "Bearer token for authentication (env: CAIB_TOKEN)")
}

// executeRequest runs one catalog API request through the shared build API
// client, which resolves the same credential sources as other caib commands.
//
// A token caib found on its own (the caib login session, the kubeconfig) is
// retried with a different one when the server rejects it. A token the caller
// named with --token or CAIB_TOKEN is not: that names the identity the
// operation should run as, and falling back could delete or publish a catalog
// image as someone else.
func executeRequest(
	cmd *cobra.Command,
	server string,
	token *string,
	method, requestPath string,
	query url.Values,
	body, out any,
	okStatuses ...int,
) error {
	insecureSkipTLS := getInsecureSkipTLS(cmd)
	call := func(client *buildapiclient.Client) error {
		return client.DoJSON(context.Background(), method, requestPath, query, body, out, okStatuses...)
	}
	if explicitTokenGiven() {
		client, err := caibcommon.CreateBuildAPIClient(server, token, insecureSkipTLS)
		if err != nil {
			return err
		}
		return call(client)
	}
	return caibcommon.ExecuteWithReauth(server, token, insecureSkipTLS, call)
}

// explicitTokenGiven reports whether the caller named a token with --token or
// CAIB_TOKEN rather than leaving caib to find one.
func explicitTokenGiven() bool {
	return strings.TrimSpace(authToken) != "" || strings.TrimSpace(os.Getenv("CAIB_TOKEN")) != ""
}

// isHTTPStatus reports whether err is an API response with the given status.
func isHTTPStatus(err error, status int) bool {
	var httpErr buildapiclient.HTTPError
	return errors.As(err, &httpErr) && httpErr.HTTPStatusCode() == status
}

// getOutputFormat returns the output format from the root command's --output-format flag.
func getOutputFormat(cmd *cobra.Command) string {
	if cmd.Root() != nil {
		if flag := cmd.Root().PersistentFlags().Lookup("output-format"); flag != nil {
			return flag.Value.String()
		}
	}
	return outputFormatTable
}

// getInsecureSkipTLS returns whether to skip TLS verification
// Checks the --insecure flag from the root command or CAIB_INSECURE env var
func getInsecureSkipTLS(cmd *cobra.Command) bool {
	// Try to get from root command's persistent flag
	if cmd.Root() != nil {
		if flag := cmd.Root().PersistentFlags().Lookup("insecure"); flag != nil {
			if val, err := strconv.ParseBool(flag.Value.String()); err == nil {
				return val
			}
		}
	}
	// Fall back to env var
	return envBool("CAIB_INSECURE")
}

// envBool parses a boolean from environment variable
func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false
	}
	return b
}
