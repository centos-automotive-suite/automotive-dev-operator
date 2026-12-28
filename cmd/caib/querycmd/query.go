// Package querycmd provides handlers for image list/show commands.
package querycmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	common "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/spf13/cobra"
)

// Options wires query handlers to caller-owned state and helper callbacks.
type Options struct {
	Connection  *commandopts.Connection
	Output      *commandopts.Output
	List        *commandopts.List
	HandleError func(error)
}

// Handler implements list/show command run functions.
type Handler struct {
	opts Options
}

// NewHandler creates a query handler.
func (o Options) withDefaults() Options {
	if o.Connection == nil {
		o.Connection = &commandopts.Connection{}
	}
	if o.Output == nil {
		o.Output = &commandopts.Output{}
	}
	if o.List == nil {
		o.List = &commandopts.List{}
	}
	return o
}

func NewHandler(opts Options) *Handler {
	return &Handler{opts: opts.withDefaults()}
}

func (h *Handler) handleError(err error) {
	if h.opts.HandleError != nil {
		h.opts.HandleError(err)
		return
	}
	panic(err)
}

func (h *Handler) resolveOutputFormat() (string, error) {
	return common.ResolveOutputFormat(&h.opts.Output.Format)
}

// RunList handles `caib image list`.
func (h *Handler) RunList(_ *cobra.Command, _ []string) {
	format, err := h.resolveOutputFormat()
	if err != nil {
		h.handleError(err)
		return
	}

	ctx := context.Background()
	if strings.TrimSpace(h.opts.Connection.ServerURL) == "" {
		h.handleError(fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')"))
		return
	}

	serverURL := strings.TrimSpace(h.opts.Connection.ServerURL)
	insecureSkipTLS := h.opts.Connection.InsecureSkipTLS

	var items []buildcontract.BuildListItem
	err = common.ExecuteWithReauth(serverURL, &h.opts.Connection.AuthToken, insecureSkipTLS, func(api *buildapiclient.Client) error {
		var listErr error
		items, listErr = api.ListBuilds(ctx, h.opts.List.AllUsers)
		return listErr
	})
	if err != nil {
		h.handleError(fmt.Errorf("error listing ImageBuilds: %w", err))
		return
	}

	h.renderList(format, items)
}

// renderList formats and prints a list of builds according to the configured output format.
func (h *Handler) renderList(format string, items []buildcontract.BuildListItem) {
	if items == nil {
		items = []buildcontract.BuildListItem{}
	}
	h.renderFormatted(format, items, func() error {
		if len(items) == 0 {
			if h.opts.List.AllUsers {
				fmt.Println("No ImageBuilds found")
			} else {
				fmt.Println("No ImageBuilds found for your user. Use --all to list builds from all users.")
			}
			return nil
		}
		return printBuildList(items)
	})
}

// RunShow handles `caib image show`.
func (h *Handler) RunShow(_ *cobra.Command, args []string) {
	format, err := h.resolveOutputFormat()
	if err != nil {
		h.handleError(err)
		return
	}

	ctx := context.Background()
	showBuildName := args[0]

	if strings.TrimSpace(h.opts.Connection.ServerURL) == "" {
		h.handleError(fmt.Errorf("server URL required (use --server, CAIB_SERVER, run 'caib login <server-url>' or 'jmp login <endpoint>')"))
		return
	}
	serverURL := strings.TrimSpace(h.opts.Connection.ServerURL)
	insecureSkipTLS := h.opts.Connection.InsecureSkipTLS

	var st *buildcontract.BuildResponse
	err = common.ExecuteWithReauth(serverURL, &h.opts.Connection.AuthToken, insecureSkipTLS, func(api *buildapiclient.Client) error {
		var getErr error
		st, getErr = api.GetBuild(ctx, showBuildName)
		return getErr
	})
	if err != nil {
		h.handleError(fmt.Errorf("error getting ImageBuild %s: %w", showBuildName, err))
		return
	}

	h.renderShow(format, st)
}

// renderShow formats and prints a single build response according to the configured output format.
func (h *Handler) renderShow(format string, st *buildcontract.BuildResponse) {
	h.renderFormatted(format, st, func() error { return printBuildDetails(st) })
}

func (h *Handler) renderFormatted(format string, data any, tablePrinter func() error) {
	common.RenderFormatted(format, data, tablePrinter, h.handleError)
}

func printBuildList(items []buildcontract.BuildListItem) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	if _, err := fmt.Fprintln(w, "NAME\tSTATUS\tNOTIFICATION\tAGE\tREQUESTED BY\tARTIFACT"); err != nil {
		return err
	}
	for _, it := range items {
		artifact := it.DiskImage
		if artifact == "" {
			artifact = it.ContainerImage
		}
		if _, err := fmt.Fprintf(
			w,
			"%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Name,
			it.Phase,
			notificationState(it.Notification),
			common.FormatAge(it.CreatedAt),
			it.RequestedBy,
			artifact,
		); err != nil {
			return err
		}
	}
	return w.Flush()
}

func printBuildDetails(st *buildcontract.BuildResponse) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	rows := [][2]string{
		{"Name", st.Name},
		{"Phase", st.Phase},
		{"Message", st.Message},
		{"External ID", valueOrDash(st.ExternalID)},
		{"Requested By", valueOrDash(st.RequestedBy)},
		{"Source Commit", valueOrDash(st.SourceCommit)},
		{"Start Time", valueOrDash(st.StartTime)},
		{"Completion Time", valueOrDash(st.CompletionTime)},
		{"Container Image", valueOrDash(st.ContainerImage)},
		{"Disk Image", valueOrDash(st.DiskImage)},
		{"Warning", valueOrDash(st.Warning)},
		{"Trace ID", valueOrDash(st.TraceID)},
	}
	if st.Notification != nil {
		rows = append(rows,
			[2]string{"Notification", string(st.Notification.State)},
			[2]string{"Notification Attempts", fmt.Sprintf("%d", st.Notification.Attempts)},
			[2]string{"Notification Error", valueOrDash(st.Notification.LastError)},
		)
	}

	if st.Parameters != nil {
		rows = append(rows,
			[2]string{"Architecture", valueOrDash(st.Parameters.Architecture)},
			[2]string{"Distro", valueOrDash(st.Parameters.Distro)},
			[2]string{"Target", valueOrDash(st.Parameters.Target)},
			[2]string{"Mode", valueOrDash(st.Parameters.Mode)},
			[2]string{"Export Format", valueOrDash(st.Parameters.ExportFormat)},
			[2]string{"Compression", valueOrDash(st.Parameters.Compression)},
			[2]string{"Storage Class", valueOrDash(st.Parameters.StorageClass)},
			[2]string{"AIB Image", valueOrDash(st.Parameters.AutomotiveImageBuilder)},
			[2]string{"Builder Image", valueOrDash(st.Parameters.BuilderImage)},
		)
		if st.ArchitectureSource != "" {
			rows = append(rows, [2]string{"Architecture Source", st.ArchitectureSource})
		}
	}

	if st.Jumpstarter != nil {
		rows = append(rows,
			[2]string{"Jumpstarter Available", fmt.Sprintf("%t", st.Jumpstarter.Available)},
			[2]string{"Jumpstarter Exporter Selector", valueOrDash(st.Jumpstarter.ExporterSelector)},
			[2]string{"Jumpstarter Exporter Name", valueOrDash(st.Jumpstarter.ExporterName)},
			[2]string{"Jumpstarter Flash Cmd", valueOrDash(st.Jumpstarter.FlashCmd)},
			[2]string{"Jumpstarter Lease ID", valueOrDash(st.Jumpstarter.LeaseID)},
		)
	}

	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "%s\t%s\n", row[0], row[1]); err != nil {
			return err
		}
	}
	return w.Flush()
}

func notificationState(status *buildcontract.NotificationStatus) string {
	if status == nil {
		return "-"
	}
	return string(status.State)
}

func valueOrDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}
