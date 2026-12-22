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
	"bufio"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/spf13/cobra"
)

var (
	removeForce bool
)

func newRemoveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove an image from the catalog",
		Long:  `Remove an image from the catalog. This does not delete the image from the registry.`,
		Args:  cobra.ExactArgs(1),
		RunE:  runRemove,
	}

	addCommonFlags(cmd)
	cmd.Flags().BoolVar(&removeForce, "force", false, "Skip confirmation prompt")

	return cmd
}

func runRemove(cmd *cobra.Command, args []string) error {
	name := args[0]

	server := serverURL
	if server == "" {
		server = config.DefaultServerWithDerive()
	}
	if server == "" {
		return fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')")
	}

	// Confirm deletion
	if !removeForce {
		format := strings.ToLower(strings.TrimSpace(getOutputFormat(cmd)))
		structured := format == outputFormatJSON || format == outputFormatYAML || format == outputFormatYML
		if clilog.IsQuiet() || structured {
			// Structured output modes must keep stdout parseable, and quiet mode
			// suppresses informational output, so send this notice to stderr
			// instead of using clilog.Infoln (which writes to stdout).
			if !clilog.IsQuiet() {
				fmt.Fprintln(os.Stderr, "Cancelled (use --force to skip confirmation)")
			}
			return nil
		}
		clilog.Infof("Removing catalog image %q...\n", name)
		fmt.Fprint(os.Stderr, "Are you sure you want to remove this image from the catalog? (y/N): ")
		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')
		response = strings.TrimSpace(strings.ToLower(response))
		if response != "y" && response != "yes" {
			clilog.Infoln("Cancelled")
			return nil
		}
	}

	token := authToken
	requestPath := fmt.Sprintf("/v1/catalog/images/%s", url.PathEscape(name))
	if err := executeRequest(cmd, server, &token, http.MethodDelete, requestPath, nil, nil, nil, http.StatusOK, http.StatusNoContent); err != nil {
		if isHTTPStatus(err, http.StatusNotFound) {
			return fmt.Errorf("catalog image %q not found", name)
		}
		return err
	}

	clilog.Infoln("✓ Removed successfully")
	return nil
}
