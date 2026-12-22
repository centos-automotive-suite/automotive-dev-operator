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
	"fmt"
	"net/http"
	"net/url"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/spf13/cobra"
)

var (
	verifyWait bool
)

func newVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify <name>",
		Short: "Manually trigger verification of a catalog image",
		Long:  `Trigger verification of a catalog image to check registry accessibility and update metadata.`,
		Args:  cobra.ExactArgs(1),
		RunE:  runVerify,
	}

	addCommonFlags(cmd)
	cmd.Flags().BoolVar(&verifyWait, "wait", true, "Wait for verification to complete")

	return cmd
}

type verifyResponse struct {
	Message   string `json:"message"`
	Triggered bool   `json:"triggered"`
}

func runVerify(cmd *cobra.Command, args []string) error {
	name := args[0]

	server := serverURL
	if server == "" {
		server = config.DefaultServerWithDerive()
	}
	if server == "" {
		return fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')")
	}

	clilog.Infof("Verifying catalog image %q...\n", name)

	token := authToken
	var result verifyResponse
	verifyPath := fmt.Sprintf("/v1/catalog/images/%s/verify", url.PathEscape(name))
	if err := executeRequest(cmd, server, &token, http.MethodPost, verifyPath, nil, nil, &result, http.StatusOK); err != nil {
		if isHTTPStatus(err, http.StatusNotFound) {
			return fmt.Errorf("catalog image %q not found", name)
		}
		return err
	}

	if result.Triggered {
		clilog.Infoln("✓ Verification triggered successfully")
	} else {
		clilog.Infof("Note: %s\n", result.Message)
	}

	// Optionally get updated status. Reuse the token the verification call
	// settled on so a recovered credential is not resolved from the rejected
	// cache again.
	if verifyWait {
		var img CatalogImageResponse
		getPath := fmt.Sprintf("/v1/catalog/images/%s", url.PathEscape(name))
		if err := executeRequest(cmd, server, &token, http.MethodGet, getPath, nil, nil, &img, http.StatusOK); err == nil {
			clilog.Infoln()
			clilog.Infof("Registry URL:  %s\n", img.RegistryURL)
			clilog.Infof("Status:        %s\n", img.Phase)
			if img.SizeBytes > 0 {
				sizeMB := float64(img.SizeBytes) / (1024 * 1024)
				sizeGB := float64(img.SizeBytes) / (1024 * 1024 * 1024)
				if sizeGB >= 1 {
					clilog.Infof("Size:          %.1f GB\n", sizeGB)
				} else {
					clilog.Infof("Size:          %.1f MB\n", sizeMB)
				}
			}
		}
	}

	return nil
}
