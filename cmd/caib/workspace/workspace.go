// Package workspace implements CLI commands for developer workspace management.
package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/config"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	serverURL       string
	authToken       string
	insecureSkipTLS bool

	// output format pointer — set by NewWorkspaceCmd from the root command's flag
	outputFormatPtr *string

	// create flags
	fromBuild        string
	leaseID          string
	architecture     string
	toolchainImage   string
	clientConfigFile string

	// resource flags
	cpuRequest    string
	memoryRequest string
	tmpfsBuildDir bool

	// wait flag (shared by create and start)
	waitForRunningFlag bool

	// auto-pause flag
	autoPauseTimeout int

	// deploy flags
	artifactMappings []string

	// sync flags
	gitTrackedOnly bool
	syncDelete     bool
)

// NewWorkspaceCmd creates the workspace command with subcommands.
// outputFormat is a pointer to the root command's --output-format flag value.
func NewWorkspaceCmd(outputFormat *string) *cobra.Command {
	outputFormatPtr = outputFormat
	cmd := &cobra.Command{
		Use:   "workspace",
		Short: "Manage developer workspaces for application building",
		Long: `Create and manage persistent developer workspaces with cross-compilation
toolchains for building C/C++/Rust applications targeting automotive boards.

Workspaces run as pods on the cluster with a persistent volume for your source
code and build artifacts. Use sync to upload source, exec to compile, and
deploy to push binaries to a board via Jumpstarter.

Examples:
  # Create a workspace with a Jumpstarter lease from a previous build
  caib workspace create my-app --from-build my-os-build

  # Sync source, build, and deploy
  caib workspace sync my-app ./src
  caib workspace exec my-app -- make -j4
  caib workspace deploy my-app --artifact /workspace/src/build/app:/usr/local/bin/app`,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			if strings.TrimSpace(serverURL) == "" {
				serverURL = config.DefaultServerWithDerive()
			}
			return nil
		},
	}

	cmd.PersistentFlags().StringVar(&serverURL, "server", config.DefaultServer(), "REST API server base URL")
	cmd.PersistentFlags().StringVar(&authToken, "token", os.Getenv("CAIB_TOKEN"), "Bearer token for authentication")
	cmd.PersistentFlags().BoolVar(&insecureSkipTLS, "insecure-skip-tls-verify", false, "skip TLS certificate verification")

	cmd.AddCommand(
		newCreateCmd(),
		newListCmd(),
		newShowCmd(),
		newDeleteCmd(),
		newStartCmd(),
		newStopCmd(),
		newSyncCmd(),
		newExecCmd(),
		newRunCmd(),
		newShellCmd(),
		newDeployCmd(),
		newBoardCmd(),
	)

	return cmd
}

func newCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a new developer workspace",
		Long: `Create a persistent workspace pod with a cross-compilation toolchain.

The workspace includes gcc, g++, cargo, cmake, meson, and the Jumpstarter CLI,
all from the AutoSD-10 nightly repos to match the target board's libraries.

Examples:
  # Basic workspace
  caib workspace create my-app

  # Workspace linked to a flashed board
  caib workspace create my-app --from-build my-os-build --client ~/.config/jumpstarter/clients/myboard.yaml

  # Workspace with explicit lease and architecture
  caib workspace create my-app --lease lease-abc123 --arch amd64 --client ~/.config/jumpstarter/clients/myboard.yaml`,
		Args: cobra.ExactArgs(1),
		Run:  runCreate,
	}

	cmd.Flags().StringVar(&fromBuild, "from-build", "", "ImageBuild name to extract Jumpstarter lease from")
	cmd.Flags().StringVar(&leaseID, "lease", "", "direct Jumpstarter lease ID")
	cmd.Flags().StringVarP(&architecture, "arch", "a", "", "target architecture (default: from OperatorConfig)")
	cmd.Flags().StringVar(&toolchainImage, "image", "", "toolchain container image (default: from OperatorConfig)")
	cmd.Flags().StringVar(&clientConfigFile, "client", "", "path to Jumpstarter client config file")
	cmd.Flags().StringVar(&cpuRequest, "cpu", "", "CPU request/limit (e.g., \"1\", \"500m\")")
	cmd.Flags().StringVar(&memoryRequest, "memory", "", "memory request/limit (e.g., \"2Gi\", \"512Mi\")")
	cmd.Flags().BoolVar(&tmpfsBuildDir, "tmpfs", false, "mount a tmpfs volume at /tmp/build for faster compilation (uses RAM)")
	cmd.Flags().IntVar(&autoPauseTimeout, "auto-pause-timeout", -1, "auto-pause timeout in minutes (0=disable, -1=use global default)")
	cmd.Flags().BoolVarP(&waitForRunningFlag, "wait", "w", true, "wait for workspace to be running")

	return cmd
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all workspaces",
		Run:   runList,
	}
}

func newShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Show workspace details",
		Args:  cobra.ExactArgs(1),
		Run:   runShow,
	}
}

func newDeleteCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a workspace and its storage",
		Args:  cobra.ExactArgs(1),
		Run:   runDelete,
	}
}

func newStartCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "start <name>",
		Short: "Start a stopped workspace",
		Long: `Start a previously stopped workspace by recreating its pod.
The workspace's persistent storage (source code, build cache, SSH keys) is preserved.

Examples:
  caib workspace start my-app`,
		Args: cobra.ExactArgs(1),
		Run:  runStart,
	}
	cmd.Flags().BoolVarP(&waitForRunningFlag, "wait", "w", true, "wait for workspace to be running")
	return cmd
}

func newStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop <name>",
		Short: "Stop a workspace without deleting its storage",
		Long: `Stop a running workspace by removing its pod while preserving the PVC.
This frees cluster CPU/memory resources while keeping all workspace data intact.
Use 'caib workspace start' to resume the workspace later.

Examples:
  caib workspace stop my-app`,
		Args: cobra.ExactArgs(1),
		Run:  runStop,
	}
}

func newSyncCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sync <name> [directory]",
		Short: "Upload local source directory to a workspace",
		Long: `Sync uploads a local directory to the workspace's /workspace/src/ path.
If no directory is specified, the current directory is used.

By default, all files in the directory are included except those excluded by
.gitignore. Use --git-tracked-only to sync only files that have been committed
or staged with git add.

Use --delete to remove files from the workspace that no longer exist locally
(similar to rsync --delete). Without this flag, stale files are left in place.
--delete leaves git repositories cloned in the workspace alone.

Examples:
  caib workspace sync my-app ./src
  caib workspace sync my-app
  caib workspace sync my-app --git-tracked-only
  caib workspace sync my-app --delete`,
		Args: cobra.RangeArgs(1, 2),
		Run:  runSync,
	}
	cmd.Flags().BoolVar(&gitTrackedOnly, "git-tracked-only", false, "sync only git-tracked files (committed or staged)")
	cmd.Flags().BoolVar(&syncDelete, "delete", false, "remove files from workspace that no longer exist locally")
	return cmd
}

func newShellCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "shell <name>",
		Short: "Open an interactive shell in a workspace",
		Long: `Open an interactive shell in the workspace, with the cross-compilation
toolchain, in a terminal that follows your terminal's size. Exits with the
shell's exit code.

The shell ends when the connection drops. For commands that must outlive it,
use caib workspace exec.

Examples:
  caib workspace shell my-app`,
		Args: cobra.ExactArgs(1),
		Run:  runShell,
	}
}

func newDeployCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "deploy <name>",
		Short: "Deploy artifacts from a workspace to a board via Jumpstarter",
		Long: `Deploy copies built artifacts from the workspace to the target board
using the Jumpstarter lease associated with the workspace.

Each --artifact flag takes a src:dest mapping. Both files and directories
are supported (uses rsync under the hood). The deploy is a workspace run, so
an interrupted deploy can be reattached with caib workspace exec --run.

Examples:
  # Single file
  caib workspace deploy my-app --artifact /workspace/src/build/app:/usr/local/bin/app

  # Multiple files
  caib workspace deploy my-app \
    --artifact /workspace/src/engine-service:/usr/local/bin/engine-service \
    --artifact /workspace/src/radio-service:/usr/local/bin/radio-service

  # Directory (trailing slash = copy contents)
  caib workspace deploy my-app --artifact /workspace/src/build/:/usr/local/bin/`,
		Args: cobra.ExactArgs(1),
		Run:  runDeploy,
	}

	cmd.Flags().StringArrayVar(&artifactMappings, "artifact", nil, "artifact mapping src:dest (repeatable, required)")
	_ = cmd.MarkFlagRequired("artifact")

	return cmd
}

func newBoardCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "board <name> [-- <command...>]",
		Short: "Run a command or open a shell on a workspace's board",
		Long: `Run a command on the board leased to the workspace, or open an interactive
SSH session on it. The workspace reaches the board over SSH through its
Jumpstarter lease, so the board need not be reachable from here.

A command runs as a workspace run, like deploy: Ctrl-C detaches without
stopping it, and an interrupted command can be reattached with
caib workspace exec --run. The CLI exits with the command's exit code, with
255 when SSH fails, or with 1 when the tunnel or SSH is not ready after about
a minute, before the command runs. Arguments after -- are preserved literally;
use sh -c for shell syntax on the board.

Without a command, the session runs in a terminal that follows your
terminal's size and ends when you log out or the connection drops. The CLI
exits with the session's exit code, or with 255 or 1 as for a command.

Examples:
  # Restart an app after deploying it
  caib workspace deploy my-app --artifact /workspace/src/build/app:/usr/local/bin/app
  caib workspace board my-app -- systemctl restart app

  # Use the board's shell for expansion
  caib workspace board my-app -- sh -c 'journalctl -u app -n 50 > /tmp/app.log'

  # Open a shell on the board
  caib workspace board my-app`,
		Args: cobra.MinimumNArgs(1),
		Run:  runBoard,
	}
}

func runCreate(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	var clientConfigB64 string
	clientInfo, err := caibcommon.ResolveJumpstarterClient(strings.TrimSpace(clientConfigFile))
	if err == nil {
		clilog.Infof("Using Jumpstarter client %q (endpoint: %s)\n", clientInfo.Name, clientInfo.Endpoint)
		clientConfigB64 = base64.StdEncoding.EncodeToString(clientInfo.Data)
	}

	req := buildcontract.WorkspaceRequest{
		Name:          name,
		FromBuild:     fromBuild,
		Lease:         leaseID,
		Arch:          architecture,
		Image:         toolchainImage,
		ClientConfig:  clientConfigB64,
		CPU:           cpuRequest,
		Memory:        memoryRequest,
		TmpfsBuildDir: tmpfsBuildDir,
	}
	if autoPauseTimeout < -1 {
		handleError(fmt.Errorf("--auto-pause-timeout must be >= -1"))
	}
	if autoPauseTimeout >= 0 {
		v := int32(autoPauseTimeout)
		req.AutoPauseTimeoutMinutes = &v
	}

	var resp *buildcontract.WorkspaceResponse
	err = caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		r, cerr := client.CreateWorkspace(context.Background(), req)
		if cerr != nil {
			return cerr
		}
		resp = r
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("failed to create workspace: %w", err))
	}

	clilog.Infof("Workspace %q created\n", resp.Name)
	clilog.Infof("  Architecture: %s\n", resp.Arch)
	if resp.Lease != "" {
		clilog.Infof("  Lease:        %s\n", resp.Lease)
	}

	if waitForRunningFlag {
		waitForRunning(resp.Name)
	} else {
		clilog.Infof("  Phase:        %s\n", resp.Phase)
	}
}

func runList(_ *cobra.Command, _ []string) {
	requireServer()

	format, err := caibcommon.ResolveOutputFormat(outputFormatPtr)
	if err != nil {
		handleError(err)
	}

	var workspaces []buildcontract.WorkspaceResponse
	err = caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		ws, cerr := client.ListWorkspaces(context.Background())
		if cerr != nil {
			return cerr
		}
		workspaces = ws
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("failed to list workspaces: %w", err))
	}

	if workspaces == nil {
		workspaces = []buildcontract.WorkspaceResponse{}
	}

	caibcommon.RenderFormatted(format, workspaces, func() error {
		if len(workspaces) == 0 {
			fmt.Println("No workspaces found")
			return nil
		}
		return printWorkspaceList(workspaces)
	}, handleError)
}

func printWorkspaceList(workspaces []buildcontract.WorkspaceResponse) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "NAME\tARCH\tPHASE\tLEASE\tAGE"); err != nil {
		return err
	}
	for _, ws := range workspaces {
		lease := ws.Lease
		if lease == "" {
			lease = "-"
		}
		age := ws.Age
		if age == "" {
			age = "-"
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", ws.Name, ws.Arch, ws.Phase, lease, age); err != nil {
			return err
		}
	}
	return w.Flush()
}

func runShow(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	format, err := caibcommon.ResolveOutputFormat(outputFormatPtr)
	if err != nil {
		handleError(err)
	}

	var ws *buildcontract.WorkspaceResponse
	err = caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		r, cerr := client.GetWorkspace(context.Background(), name)
		if cerr != nil {
			return cerr
		}
		ws = r
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("failed to get workspace: %w", err))
	}

	caibcommon.RenderFormatted(format, ws, func() error {
		return printWorkspaceDetails(ws)
	}, handleError)
}

func printWorkspaceDetails(ws *buildcontract.WorkspaceResponse) error {
	fmt.Printf("Name:         %s\n", ws.Name)
	fmt.Printf("Architecture: %s\n", ws.Arch)
	fmt.Printf("Phase:        %s\n", ws.Phase)
	if ws.Reason != "" {
		fmt.Printf("Reason:       %s\n", ws.Reason)
	}
	if ws.Message != "" {
		fmt.Printf("Message:      %s\n", ws.Message)
	}
	fmt.Printf("Pod:          %s\n", ws.PodName)
	if ws.Lease != "" {
		fmt.Printf("Lease:        %s\n", ws.Lease)
	}
	if ws.Age != "" {
		fmt.Printf("Age:          %s\n", ws.Age)
	}
	fmt.Printf("Auto-pause:   %s\n", ws.AutoPauseTimeout)
	if ws.LastActivity != "" {
		fmt.Printf("Last active:  %s\n", ws.LastActivity)
	}
	return nil
}

func runDelete(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	err := caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		return client.DeleteWorkspace(context.Background(), name)
	})
	if err != nil {
		handleError(fmt.Errorf("failed to delete workspace: %w", err))
	}

	clilog.Infof("Workspace %q deleted\n", name)
}

func runStart(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	var resp *buildcontract.WorkspaceResponse
	err := caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		r, cerr := client.StartWorkspace(context.Background(), name)
		if cerr != nil {
			return cerr
		}
		resp = r
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("failed to start workspace: %w", err))
	}

	if waitForRunningFlag {
		clilog.Infof("Workspace %q starting...\n", resp.Name)
		waitForRunning(resp.Name)
	} else {
		clilog.Infof("Workspace %q starting (phase: %s)\n", resp.Name, resp.Phase)
	}
}

func runStop(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	var resp *buildcontract.WorkspaceResponse
	err := caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		r, cerr := client.StopWorkspace(context.Background(), name)
		if cerr != nil {
			return cerr
		}
		resp = r
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("failed to stop workspace: %w", err))
	}

	clilog.Infof("Workspace %q stopped (storage preserved)\n", resp.Name)
}

func runSync(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	srcDir := "."
	if len(args) > 1 {
		srcDir = args[1]
	}

	absDir, err := filepath.Abs(srcDir)
	if err != nil {
		handleError(fmt.Errorf("invalid directory: %w", err))
	}
	info, err := os.Stat(absDir)
	if err != nil || !info.IsDir() {
		handleError(fmt.Errorf("source directory does not exist or is not a directory: %s", absDir))
	}

	files, err := gitListFiles(absDir, gitTrackedOnly)
	if err != nil {
		handleError(fmt.Errorf("failed to list files: %w", err))
	}
	if len(files) == 0 {
		handleError(fmt.Errorf("no files found in %s", absDir))
	}

	manifest := computeManifest(absDir, files)
	if syncDelete {
		if gitTrackedOnly {
			fmt.Fprintf(os.Stderr, "Warning: --git-tracked-only with --delete removes remote files that are not git-tracked locally\n")
		}
		if err := abortDeleteIfUnreadable(absDir, files, manifest); err != nil {
			handleError(err)
		}
	}
	planReq := buildcontract.SyncPlanRequest{
		Files:          manifest,
		IncludeDeleted: syncDelete,
	}

	var plan *buildcontract.SyncPlanResponse
	err = caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		p, cerr := client.SyncPlan(context.Background(), name, planReq)
		if cerr != nil {
			return cerr
		}
		plan = p
		return nil
	})
	if err != nil {
		if syncDelete {
			handleError(fmt.Errorf("sync plan required for --delete: %w", err))
		}
		// Fall back to full overlay sync — warn so users know why delta didn't work
		fmt.Fprintf(os.Stderr, "Warning: sync plan unavailable (%v), uploading all files\n", err)
		clilog.Infof("Syncing %d files to workspace %q...\n", len(files), name)
		uploadFiles(name, buildcontract.SyncUploadRequest{}, absDir, files)
		return
	}

	if syncDelete && !plan.IncludeDeleted {
		handleError(fmt.Errorf("server does not support --delete; upgrade the build API"))
	}
	if syncDelete {
		plan.Deleted = filterDeletedMissingLocal(absDir, plan.Deleted)
	}

	if len(plan.Changed) == 0 && len(plan.Deleted) == 0 {
		clilog.Infof("Workspace %q is up to date (%d files)\n", name, plan.Unchanged)
		return
	}

	// The deletes go with the upload, so the workspace applies both or
	// neither: a rejected upload leaves the stale files in place.
	var req buildcontract.SyncUploadRequest
	if syncDelete && len(plan.Deleted) > 0 {
		for _, f := range plan.Deleted {
			fmt.Fprintf(os.Stderr, "  delete: %s\n", f)
		}
		clilog.Infof("Removing %d stale file(s) from workspace %q...\n", len(plan.Deleted), name)
		req.Delete = plan.Deleted
	}
	if len(plan.Changed) > 0 {
		clilog.Infof("Syncing %d changed files to workspace %q (%d unchanged)...\n",
			len(plan.Changed), name, plan.Unchanged)
	}
	uploadFiles(name, req, absDir, plan.Changed)
}

// uploadFiles uploads files from absDir to the workspace, with req's
// deletes. It reads them as the upload goes, again if a new login retries
// it, so the upload's size costs no memory.
func uploadFiles(name string, req buildcontract.SyncUploadRequest, absDir string, files []string) {
	total := filesSize(absDir, files)
	err := caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		progress := newUploadProgress(total)
		archive := streamArchive(absDir, files, progress)
		err := client.SyncWorkspace(context.Background(), name, req, archive)
		_ = archive.Close()
		progress.finish()
		return err
	})
	if err != nil {
		handleError(fmt.Errorf("failed to sync workspace: %w", err))
	}
	clilog.Infoln("Files synced")
}

// filesSize returns how many bytes the regular files among files hold.
func filesSize(absDir string, files []string) int64 {
	var total int64
	for _, name := range files {
		if info, err := os.Lstat(filepath.Join(absDir, name)); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

// streamArchive writes the files as the workspace takes them, a tar archive
// compressed with zstd, into the reader it returns as the reader is read,
// and copies their contents to progress as it goes. A failure to write the
// archive fails the read, and closing the reader stops the writing and waits
// for it to end.
func streamArchive(absDir string, files []string, progress io.Writer) io.ReadCloser {
	reader, writer := io.Pipe()
	stream := &archiveStream{PipeReader: reader, written: make(chan struct{})}
	go func() {
		defer close(stream.written)
		_ = writer.CloseWithError(writeArchive(absDir, files, writer, progress))
	}()
	return stream
}

type archiveStream struct {
	*io.PipeReader
	written chan struct{}
}

func (s *archiveStream) Close() error {
	err := s.PipeReader.Close()
	<-s.written
	return err
}

func writeArchive(absDir string, files []string, w, progress io.Writer) error {
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return err
	}
	err = tarTrackedFiles(absDir, files, zw, progress)
	if closeErr := zw.Close(); err == nil {
		err = closeErr
	}
	return err
}

// computeManifest returns the version of each file, which the plan compares
// with the workspace's copy.
func computeManifest(baseDir string, files []string) map[string]string {
	manifest := make(map[string]string, len(files))
	for _, relPath := range files {
		version, err := buildcontract.SyncFileVersion(filepath.Join(baseDir, relPath))
		if err == nil && version == "" {
			err = errors.New("not a regular file or symlink")
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: skipping %s: %v\n", relPath, err)
			continue
		}
		manifest[relPath] = version
	}
	return manifest
}

// abortDeleteIfUnreadable refuses --delete when a git-listed path was omitted
// from the manifest for any reason other than confirmed absence. Omitting an
// unreadable-but-present file would make the server treat it as remote-only.
func abortDeleteIfUnreadable(baseDir string, files []string, manifest map[string]string) error {
	for _, rel := range files {
		if _, ok := manifest[rel]; ok {
			continue
		}
		gone, err := goneLocally(baseDir, rel)
		if err != nil {
			return fmt.Errorf("refusing --delete: %s: %w", rel, err)
		}
		if !gone {
			return fmt.Errorf("refusing --delete: %s exists locally but could not be checked (aborting to avoid deleting the remote copy)", rel)
		}
	}
	return nil
}

// filterDeletedMissingLocal drops remote files that still exist locally
// (including gitignored files) so --delete matches "no longer exist locally".
func filterDeletedMissingLocal(baseDir string, deleted []string) []string {
	if len(deleted) == 0 {
		return nil
	}
	out := make([]string, 0, len(deleted))
	for _, rel := range deleted {
		if gone, err := goneLocally(baseDir, rel); err == nil && gone {
			out = append(out, rel)
		}
	}
	return out
}

// goneLocally reports whether rel no longer exists as a file in baseDir. A
// directory at the path, or a file where the path needs a directory, counts
// as gone: the workspace's copy must be deleted before the upload can
// replace it.
func goneLocally(baseDir, rel string) (bool, error) {
	info, err := os.Lstat(filepath.Join(baseDir, rel))
	if err == nil {
		return info.IsDir(), nil
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return true, nil
	}
	return false, err
}

// gitListFiles returns files relative to dir. When trackedOnly is true, only
// git-indexed files are returned. Otherwise both tracked and untracked files
// are returned, excluding those matched by .gitignore.
func gitListFiles(dir string, trackedOnly bool) ([]string, error) {
	args := []string{"ls-files", "-z", "--cached", "--exclude-standard"}
	if !trackedOnly {
		args = append(args, "--others")
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files failed (is this a git repo?): %w", err)
	}
	var files []string
	for f := range bytes.SplitSeq(bytes.TrimRight(out, "\x00"), []byte{0}) {
		if len(f) > 0 {
			files = append(files, string(f))
		}
	}
	return files, nil
}

// tarTrackedFiles writes a tar archive of the given files (relative to baseDir)
// to w, and their contents to progress.
func tarTrackedFiles(baseDir string, files []string, w, progress io.Writer) error {
	tw := tar.NewWriter(w)
	defer func() { _ = tw.Close() }()

	for _, relPath := range files {
		absPath := filepath.Join(baseDir, relPath)
		fi, err := os.Lstat(absPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: skipping %s: %v\n", relPath, err)
			continue
		}

		var linkTarget string
		if fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, err = os.Readlink(absPath)
			if err != nil {
				return fmt.Errorf("reading symlink %s: %w", relPath, err)
			}
		} else if !fi.Mode().IsRegular() {
			continue
		}

		hdr, err := tar.FileInfoHeader(fi, linkTarget)
		if err != nil {
			return fmt.Errorf("creating tar header for %s: %w", relPath, err)
		}
		hdr.Name = relPath
		// The workspace keeps the archive's modification times, which plans
		// compare to the nanosecond. Without a format, tar rounds them to the
		// second.
		hdr.Format = tar.FormatPAX

		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("writing tar header for %s: %w", relPath, err)
		}

		if fi.Mode().IsRegular() {
			f, err := os.Open(absPath)
			if err != nil {
				return fmt.Errorf("opening %s: %w", relPath, err)
			}
			_, err = io.Copy(tw, io.TeeReader(f, progress))
			_ = f.Close()
			if err != nil {
				return fmt.Errorf("writing %s to tar: %w", relPath, err)
			}
		}
	}

	return nil
}

func runShell(_ *cobra.Command, args []string) {
	runTerminal(args[0], (*buildapiclient.Client).ShellWorkspace)
}

// runTerminal relays this terminal to the session that open starts, and exits
// with the session's exit code.
func runTerminal(name string, open func(*buildapiclient.Client, context.Context, string) (*websocket.Conn, error)) {
	requireServer()

	fd := int(os.Stdin.Fd())
	// The shell's terminal follows this one's size. Watching for resizes
	// first means none is missed between reading the size and relaying.
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	size, err := terminalSize(fd)
	if err != nil {
		handleError(fmt.Errorf("stdin is not a terminal"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ws *websocket.Conn
	err = caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
		conn, cerr := open(client, ctx, name)
		if cerr != nil {
			return cerr
		}
		ws = conn
		return nil
	})
	if err != nil {
		handleError(fmt.Errorf("shell failed: %w", err))
	}
	defer func() { _ = ws.Close() }()

	oldState, err := term.MakeRaw(fd)
	if err != nil {
		handleError(fmt.Errorf("failed to set raw terminal: %w", err))
	}
	restore := func() { _ = term.Restore(fd, oldState) }
	sigCh := make(chan os.Signal, 1)
	// Ctrl-C reaches the shell as a keystroke; these come from elsewhere.
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sigCh
		restore()
		os.Exit(1)
	}()

	resizes := make(chan buildcontract.WorkspaceShellSize)
	go func() {
		for range winch {
			if size, err := terminalSize(fd); err == nil {
				resizes <- size
			}
		}
	}()

	code, err := shellSession(ws, os.Stdin, os.Stdout, size, resizes)
	restore()
	if err != nil {
		handleError(err)
	}
	os.Exit(code)
}

func terminalSize(fd int) (buildcontract.WorkspaceShellSize, error) {
	cols, rows, err := term.GetSize(fd)
	return buildcontract.WorkspaceShellSize{Cols: uint16(cols), Rows: uint16(rows)}, err
}

// shellSession relays a terminal of the given size to a workspace shell until
// the shell ends, and returns its exit code. The protocol is described at
// buildcontract.WorkspaceShellSize.
func shellSession(
	conn *websocket.Conn,
	stdin io.Reader,
	stdout io.Writer,
	size buildcontract.WorkspaceShellSize,
	resizes <-chan buildcontract.WorkspaceShellSize,
) (int, error) {
	var writes sync.Mutex
	write := func(kind int, data []byte) error {
		writes.Lock()
		defer writes.Unlock()
		return conn.WriteMessage(kind, data)
	}
	sendSize := func(size buildcontract.WorkspaceShellSize) error {
		data, _ := json.Marshal(size)
		return write(websocket.TextMessage, data)
	}
	// The shell gets the terminal's size before any keystrokes.
	if err := sendSize(size); err != nil {
		return 0, fmt.Errorf("shell connection lost: %w", err)
	}
	go func() {
		for size := range resizes {
			if sendSize(size) != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if write(websocket.BinaryMessage, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				_ = write(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
		}
	}()
	for {
		_, data, err := conn.ReadMessage()
		if err == nil {
			if _, err := stdout.Write(data); err != nil {
				return 0, fmt.Errorf("print shell output: %w", err)
			}
			continue
		}
		var closed *websocket.CloseError
		if !errors.As(err, &closed) {
			return 0, fmt.Errorf("shell connection lost: %w", err)
		}
		if closed.Code != websocket.CloseNormalClosure {
			return 0, fmt.Errorf("shell ended: %s", closed.Error())
		}
		code, err := strconv.Atoi(closed.Text)
		if err != nil {
			return 0, fmt.Errorf("shell ended without an exit code")
		}
		return code, nil
	}
}

func runDeploy(_ *cobra.Command, args []string) {
	requireServer()
	name := args[0]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	artifacts := make([]buildcontract.ArtifactMapping, 0, len(artifactMappings))
	for _, m := range artifactMappings {
		parts := strings.SplitN(m, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			handleError(fmt.Errorf("invalid artifact mapping %q: expected src:dest", m))
		}
		artifacts = append(artifacts, buildcontract.ArtifactMapping{Src: parts[0], Dest: parts[1]})
	}

	req := buildcontract.WorkspaceDeployRequest{ID: uuid.NewString(), Artifacts: artifacts}
	if len(artifacts) == 1 {
		clilog.Infof("Deploying %s -> %s\n", artifacts[0].Src, artifacts[0].Dest)
	} else {
		clilog.Infof("Deploying %d artifacts to board...\n", len(artifacts))
	}
	clilog.Statusf("Run: %s (reattach: caib workspace exec %s --run %s)\n", req.ID, name, req.ID)
	err := createRun(ctx, withRunClient, time.Second, func(ctx context.Context, client *buildapiclient.Client) error {
		_, err := client.DeployWorkspace(ctx, name, req)
		return err
	})
	if err != nil {
		stop()
		handleError(fmt.Errorf("deploy failed: %w", err))
	}
	followRunAndExit(ctx, stop, name, req.ID, 0)
}

func runBoard(_ *cobra.Command, args []string) {
	name := args[0]
	if len(args) == 1 {
		runTerminal(name, (*buildapiclient.Client).BoardShellWorkspace)
		return
	}
	requireServer()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	req := buildcontract.WorkspaceBoardRequest{ID: uuid.NewString(), Command: buildcontract.ShellCommand(args[1:]...)}
	clilog.Statusf("Run: %s (reattach: caib workspace exec %s --run %s)\n", req.ID, name, req.ID)
	err := createRun(ctx, withRunClient, time.Second, func(ctx context.Context, client *buildapiclient.Client) error {
		_, err := client.BoardCommandWorkspace(ctx, name, req)
		return err
	})
	if err != nil {
		stop()
		handleError(fmt.Errorf("board command failed: %w", err))
	}
	followRunAndExit(ctx, stop, name, req.ID, 0)
}

func waitForRunning(name string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	timeout := time.After(5 * time.Minute)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	isTTY := term.IsTerminal(int(os.Stdout.Fd()))
	lastStatus := ""
	lastReason := ""

	for {
		select {
		case <-ctx.Done():
			fmt.Println()
			return
		case <-timeout:
			fmt.Println()
			err := fmt.Errorf("timed out waiting for workspace %q to be running", name)
			if lastStatus != "" {
				err = fmt.Errorf("%w (last status: %s)", err, lastStatus)
			}
			handleError(workspaceStatusError(err, lastReason))
		case <-ticker.C:
			var ws *buildcontract.WorkspaceResponse
			err := caibcommon.ExecuteWithReauth(serverURL, &authToken, insecureSkipTLS, func(client *buildapiclient.Client) error {
				r, cerr := client.GetWorkspace(ctx, name)
				if cerr != nil {
					return cerr
				}
				ws = r
				return nil
			})
			if err != nil {
				continue // transient error, retry
			}

			showProgress := !clilog.IsQuiet()
			status := ws.Phase
			lastReason = ws.Reason
			if ws.Reason != "" {
				status += " (" + ws.Reason + ")"
			}
			if ws.Message != "" {
				status += ": " + ws.Message
			}
			if status != lastStatus {
				lastStatus = status
				if showProgress {
					if isTTY {
						fmt.Printf("\r  Phase:        %s\033[K", status)
					} else {
						fmt.Printf("  Phase: %s\n", status)
					}
				}
			}

			switch ws.Phase {
			case "Running":
				if isTTY && showProgress {
					fmt.Println()
				}
				return
			case "Stopped":
				if isTTY && showProgress {
					fmt.Println()
				}
				handleError(caibcommon.NewActionableError(
					fmt.Errorf("workspace %q is stopped (auto-paused due to inactivity)", name),
					"caib workspace start "+name,
				))
			case "Failed":
				if isTTY && showProgress {
					fmt.Println()
				}
				handleError(workspaceFailureError(name, ws))
			}
		}
	}
}

func workspaceFailureError(name string, ws *buildcontract.WorkspaceResponse) error {
	err := fmt.Errorf("workspace %q failed", name)
	if ws.Reason != "" {
		err = fmt.Errorf("workspace %q failed (%s)", name, ws.Reason)
	}
	if ws.Message != "" {
		err = fmt.Errorf("%w: %s", err, ws.Message)
	}

	return workspaceStatusError(err, ws.Reason)
}

func workspaceStatusError(err error, reason string) error {
	switch reason {
	case string(automotivev1alpha1.WorkspaceReasonImagePulling):
		return caibcommon.NewActionableError(err, "verify the workspace image name and registry access")
	case string(automotivev1alpha1.WorkspaceReasonScheduling):
		return caibcommon.NewActionableError(err, "contact your service administrator to check cluster capacity for the requested architecture")
	default:
		return fmt.Errorf("%w; contact your service administrator with this status", err)
	}
}

func requireServer() {
	if serverURL == "" {
		handleError(caibcommon.ServerURLRequiredError("caib workspace --server <server-url>"))
	}
}

func handleError(err error) {
	fmt.Fprintln(os.Stderr, caibcommon.FormatError(err))
	os.Exit(1)
}

// uploadProgress counts the bytes written to it out of total and renders an
// upload progress bar using the same visual style as the build progress bar
// (█░).
type uploadProgress struct {
	total int64
	sent  int64
	last  int // last printed percentage
	isTTY bool
}

func newUploadProgress(total int64) *uploadProgress {
	return &uploadProgress{
		total: total,
		isTTY: term.IsTerminal(int(os.Stderr.Fd())),
		last:  -1,
	}
}

func (p *uploadProgress) Write(b []byte) (int, error) {
	p.sent += int64(len(b))
	if p.total > 0 {
		pct := int(min(p.sent, p.total) * 100 / p.total)
		if pct != p.last {
			p.last = pct
			p.render(pct)
		}
	}
	return len(b), nil
}

func (p *uploadProgress) render(pct int) {
	if clilog.IsQuiet() {
		return
	}
	barWidth := 30
	filled := barWidth * pct / 100
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)
	sizeInfo := fmt.Sprintf("%s / %s", humanSize(p.sent), humanSize(p.total))
	if p.isTTY {
		_, _ = fmt.Fprintf(os.Stderr, "\r  Upload   │%s│ %3d%% %s", bar, pct, sizeInfo)
	} else if pct%25 == 0 || pct == 100 {
		_, _ = fmt.Fprintf(os.Stderr, "  Upload: %d%% %s\n", pct, sizeInfo)
	}
}

func (p *uploadProgress) finish() {
	if p.total > 0 && p.isTTY && !clilog.IsQuiet() {
		_, _ = fmt.Fprintln(os.Stderr)
	}
}

func humanSize(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
