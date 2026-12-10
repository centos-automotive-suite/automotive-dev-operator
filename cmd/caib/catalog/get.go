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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func newGetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Get detailed information about a catalog image",
		Long:  `Retrieve detailed information about a specific catalog image including metadata and status.`,
		Args:  cobra.ExactArgs(1),
		RunE:  runGet,
	}

	addCommonFlags(cmd)
	return cmd
}

func runGet(cmd *cobra.Command, args []string) error {
	name := args[0]

	server := serverURL
	if server == "" {
		server = config.DefaultServerWithDerive()
	}
	if server == "" {
		return fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')")
	}

	token, err := resolveAuthToken(cmd, server)
	if err != nil {
		return err
	}

	reqURL := fmt.Sprintf("%s/v1/catalog/images/%s", server, name)

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+token)

	client := newHTTPClient(getInsecureSkipTLS(cmd))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to make request: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to close response body: %v\n", err)
		}
	}()

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("catalog image %q not found", name)
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("request failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	format := strings.ToLower(strings.TrimSpace(getOutputFormat(cmd)))
	switch format {
	case outputFormatJSON:
		var result map[string]any
		if err := json.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("failed to parse JSON response: %w", err)
		}
		output, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(output))
	case outputFormatYAML, outputFormatYML:
		var result map[string]any
		if err := json.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("failed to parse JSON response: %w", err)
		}
		output, _ := yaml.Marshal(result)
		fmt.Print(string(output))
	case outputFormatTable:
		var img CatalogImageResponse
		if err := json.Unmarshal(body, &img); err != nil {
			return fmt.Errorf("failed to parse response: %w", err)
		}
		printImageDetails(img)
	default:
		return fmt.Errorf("invalid output format %q (supported: table, json, yaml)", format)
	}

	return nil
}

func printImageDetails(img CatalogImageResponse) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer func() {
		if err := w.Flush(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to flush output: %v\n", err)
		}
	}()

	target := ""
	if len(img.Targets) > 0 {
		names := make([]string, len(img.Targets))
		for i, t := range img.Targets {
			names[i] = t.Name
		}
		target = strings.Join(names, ", ")
	}

	rows := [][2]string{
		{"Name", img.Name},
		{"Registry URL", img.RegistryURL},
		{"S3 URL", img.S3URL},
		{"Digest", img.Digest},
		{"Phase", img.Phase},
		{"Architecture", img.Architecture},
		{"Distro", img.Distro},
		{"Targets", target},
		{"Build Mode", img.BuildMode},
		{"Export Format", img.ExportFormat},
		{"Created At", img.CreatedAt},
		{"Published At", img.PublishedAt},
	}
	if img.ScheduleName != "" {
		rows = append(rows, [2]string{"Schedule", img.ScheduleName})
	}
	if img.SourceType != "" {
		rows = append(rows, [2]string{"Source Type", img.SourceType})
	}
	if img.SourceImageBuild != "" {
		rows = append(rows, [2]string{"Source Build", img.SourceImageBuild})
	}
	if len(img.Tags) > 0 {
		rows = append(rows, [2]string{"Tags", strings.Join(img.Tags, ", ")})
	}
	if img.SizeBytes > 0 {
		rows = append(rows, [2]string{"Size", formatBytes(img.SizeBytes)})
	}
	if img.DownloadURL != "" {
		rows = append(rows, [2]string{"Download URL", img.DownloadURL})
	}
	if img.StatusReason != "" {
		reason := img.StatusReason
		if img.StatusMessage != "" {
			reason += ": " + img.StatusMessage
		}
		rows = append(rows, [2]string{"Status Reason", reason})
	}

	// Build provenance (builder, AIB and operator versions, command, source).
	keys := make([]string, 0, len(img.Annotations))
	for key := range img.Annotations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		label := key[strings.LastIndex(key, "/")+1:]
		rows = append(rows, [2]string{"Build " + label, strings.ReplaceAll(img.Annotations[key], "\n", " ")})
	}

	for _, row := range rows {
		if row[1] == "" {
			continue
		}
		if _, err := fmt.Fprintf(w, "%s:\t%s\n", row[0], row[1]); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to write output row: %v\n", err)
			return
		}
	}
}

func formatBytes(b int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
