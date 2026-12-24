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

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/spf13/cobra"
)

var (
	publishCatalogName string
	publishTags        []string
	publishWait        bool
)

func newPublishCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "publish <imagebuild-name>",
		Short: "Publish a completed ImageBuild to the catalog",
		Long:  `Promote a completed ImageBuild to the catalog, making it discoverable for deployment.`,
		Args:  cobra.ExactArgs(1),
		RunE:  runPublish,
	}

	addCommonFlags(cmd)
	cmd.Flags().StringVar(&publishCatalogName, "catalog-name", "", "Name for catalog image (default: ImageBuild name)")
	cmd.Flags().StringArrayVar(&publishTags, "tags", nil, "Tags to apply (can be used multiple times)")
	cmd.Flags().BoolVar(&publishWait, "wait", true, "Wait for publishing to complete")

	return cmd
}

type publishRequest struct {
	ImageBuildName   string   `json:"imageBuildName"`
	CatalogImageName string   `json:"catalogImageName,omitempty"`
	Tags             []string `json:"tags,omitempty"`
}

func runPublish(cmd *cobra.Command, args []string) error {
	imageBuildName := args[0]

	server := serverURL
	if server == "" {
		server = config.DefaultServerWithDerive()
	}
	if server == "" {
		return fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')")
	}

	clilog.Infof("Publishing ImageBuild %q to catalog...\n", imageBuildName)

	reqBody := publishRequest{
		ImageBuildName:   imageBuildName,
		CatalogImageName: publishCatalogName,
		Tags:             publishTags,
	}

	token := authToken
	var result CatalogImageResponse
	if err := executeRequest(cmd, server, &token, http.MethodPost, "/v1/catalog/publish", nil, reqBody, &result, http.StatusCreated); err != nil {
		if isHTTPStatus(err, http.StatusNotFound) {
			return fmt.Errorf("ImageBuild %q not found", imageBuildName)
		}
		return err
	}

	clilog.Infoln("✓ Published successfully")
	clilog.Infoln()
	clilog.Infof("Catalog Image: %s\n", result.Name)
	clilog.Infof("Registry URL:  %s\n", result.RegistryURL)
	clilog.Infof("Architecture:  %s\n", result.Architecture)
	clilog.Infof("Distro:        %s\n", result.Distro)
	if len(result.Targets) > 0 {
		clilog.Infof("Target:        %s\n", result.Targets[0].Name)
	}
	clilog.Infof("Status:        %s\n", result.Phase)

	return nil
}
