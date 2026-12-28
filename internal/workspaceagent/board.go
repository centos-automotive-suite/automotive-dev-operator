package workspaceagent

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

const (
	boardLogin = "root@127.0.0.1"
	// checkWait bounds one check whether the board answers. A connection kept
	// from before the board lost power takes ssh much longer to give up on.
	checkWait = 5 * time.Second
)

// workspaceKey is the SSH key that the workspace's pod creates when it starts.
// It is a variable only so that tests can use a key of their own.
var workspaceKey = "/workspace/.ssh/id_ed25519"

var errBoardUsage = errors.New(`usage: workspace-agent board deploy|command|shell [--state-dir DIR] --lease LEASE -- [args]

  deploy SRC DEST ...  copy files from the workspace to the board
  command COMMAND      run a command in the board's shell
  shell                open a session on the board in this terminal`)

// BoardDeploy returns the command of a run that copies artifacts to the board
// that lease is for.
func BoardDeploy(lease string, artifacts []buildcontract.ArtifactMapping) string {
	args := boardArgs("deploy", lease)
	for _, artifact := range artifacts {
		args = append(args, artifact.Src, artifact.Dest)
	}
	return buildcontract.ShellCommand(args...)
}

// BoardCommand returns the command of a run that runs command in the shell of
// the board that lease is for, and exits with its exit code: 255 when SSH
// fails, or 1 when the board cannot be reached.
func BoardCommand(lease, command string) string {
	return buildcontract.ShellCommand(append(boardArgs("command", lease), command)...)
}

// BoardShell returns the command of a workspace shell that is a session on the
// board that lease is for.
func BoardShell(lease string) string {
	return buildcontract.ShellCommand(boardArgs("shell", lease)...)
}

func boardArgs(action, lease string) []string {
	return []string{Binary, "board", action, "--lease", lease, "--"}
}

// Board is the agent's board subcommand: what a run with one of the commands
// above does, as the run's process. It prints the run's output and returns its
// exit code.
func Board(args []string) int {
	code, err := runBoard(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "workspace-agent:", err)
		return 1
	}
	return code
}

func runBoard(args []string) (int, error) {
	if len(args) == 0 {
		return 0, errBoardUsage
	}
	action := args[0]
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	stateDir := flags.String("state-dir", StateDir, "state directory of the agent that keeps the tunnel")
	lease := flags.String("lease", "", "Jumpstarter lease for the board")
	if err := flags.Parse(args[1:]); err != nil {
		return 0, err
	}
	if *lease == "" {
		return 0, errBoardUsage
	}
	args = flags.Args()
	b := &board{agent: tunnelClient(*stateDir), lease: *lease, key: workspaceKey, wait: boardWait, check: checkWait, log: os.Stdout}
	ctx := context.Background()
	switch {
	case action == "deploy" && len(args) > 0 && len(args)%2 == 0:
		return b.deploy(ctx, args)
	case action == "command" && len(args) == 1:
		// ssh looks for options after its destination too, up to "--".
		return 0, b.ssh(ctx, boardLogin, "--", args[0])
	case action == "shell" && len(args) == 0:
		return 0, b.ssh(ctx, "-t", boardLogin)
	default:
		return 0, errBoardUsage
	}
}

// board is the workspace's board as a run reaches it.
type board struct {
	agent *Client
	lease string
	// key is the workspace's SSH key. Its public half is next to it.
	key         string
	wait, check time.Duration
	log         io.Writer
}

// deploy copies each source in artifacts to the destination after it, and
// returns the exit code of the first rsync that fails.
func (b *board) deploy(ctx context.Context, artifacts []string) (int, error) {
	ssh, err := b.connect(ctx)
	if err != nil {
		return 0, err
	}
	for artifact := range slices.Chunk(artifacts, 2) {
		// Without "--", rsync takes a source that starts with "-" for an
		// option, and can then copy nothing and still exit 0.
		rsync := exec.CommandContext(ctx, "rsync", "-avz", "--chmod=+x", "-e", strings.Join(ssh, " "), "--", artifact[0], boardLogin+":"+artifact[1])
		rsync.Stdout, rsync.Stderr = b.log, b.log
		_, _ = fmt.Fprintln(b.log, "+", buildcontract.ShellCommand(rsync.Args...))
		err := rsync.Run()
		if failed, ok := errors.AsType[*exec.ExitError](err); ok {
			return exitCode(failed.Sys().(syscall.WaitStatus)), nil
		}
		if err != nil {
			return 0, err
		}
	}
	_, _ = fmt.Fprintf(b.log, "Deploy complete: %d artifact(s)\n", len(artifacts)/2)
	return 0, nil
}

// ssh turns this process into an ssh to the board, so that the run's terminal,
// signals and exit code are ssh's. It returns only when that fails.
func (b *board) ssh(ctx context.Context, args ...string) error {
	ssh, err := b.connect(ctx)
	if err != nil {
		return err
	}
	path, err := exec.LookPath(ssh[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, slices.Concat(ssh, args), os.Environ())
}

// connect returns the ssh command that reaches the board, once the board
// answers it. A board that does not is powered on: a flash leaves it off.
func (b *board) connect(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Silent for a tunnel that is open, so a command's output is its own.
	slow := time.AfterFunc(time.Second, func() { _, _ = fmt.Fprintln(b.log, "Waiting for the tunnel to the board...") })
	ctx, tunnel, err := b.tunnel(ctx)
	slow.Stop()
	if err != nil {
		return nil, err
	}
	// Later runs use the connection that the first one opens. Its path names
	// the port, so it does not outlive the tunnel.
	ssh := []string{"ssh", "-p", tunnel.Port, "-i", b.key, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR", "-o", "ConnectTimeout=3", "-o", "ServerAliveInterval=10",
		"-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/.ssh-mux-%r@%h:%p", "-o", "ControlPersist=600"}
	if b.login(ctx, ssh) == nil {
		return ssh, nil
	}
	_, _ = fmt.Fprintln(b.log, "The board does not answer; powering it on...")
	if err := b.powerOn(ctx); err != nil {
		// Not every lease has a power switch, and the board may be starting.
		_, _ = fmt.Fprintln(b.log, "Could not power the board on:", err)
	}
	for deadline := time.Now().Add(b.wait); ; time.Sleep(time.Second) {
		err := b.login(ctx, ssh)
		switch {
		case err == nil:
			return ssh, nil
		case ctx.Err() != nil:
			return nil, context.Cause(ctx)
		case time.Now().After(deadline):
			// The tunnel may be what is wrong, so the next run gets a new one.
			return nil, errors.Join(fmt.Errorf("timed out waiting for SSH to the board\n%w", err),
				b.agent.call(ctx, http.MethodDelete, "/tunnel/"+strconv.Itoa(tunnel.ID), nil, nil))
		}
	}
}

// tunnel asks the agent for the tunnel to the board. The context it returns
// ends with the tunnel, and its cause says why.
func (b *board) tunnel(ctx context.Context) (context.Context, tunnelMessage, error) {
	resp, err := b.agent.request(ctx, http.MethodPost, "/tunnel?"+url.Values{"lease": {b.lease}}.Encode(), nil)
	if err != nil {
		return nil, tunnelMessage{}, err
	}
	messages := json.NewDecoder(resp.Body)
	var open tunnelMessage
	if err := messages.Decode(&open); err != nil {
		_ = resp.Body.Close()
		return nil, tunnelMessage{}, fmt.Errorf("invalid workspace agent response: %w", err)
	}
	ctx, end := context.WithCancelCause(ctx)
	go func() {
		defer func() { _ = resp.Body.Close() }()
		var last tunnelMessage
		if err := messages.Decode(&last); err != nil {
			end(fmt.Errorf("lost the workspace agent: %w", err))
			return
		}
		end(errors.New(last.Ended))
	}()
	return ctx, open, nil
}

// login checks that the board answers and lets the workspace in, with its key
// or, on development images, with the password that adds the key.
func (b *board) login(ctx context.Context, ssh []string) error {
	check, cancel := context.WithTimeoutCause(ctx, b.check, fmt.Errorf("no answer within %s", b.check))
	defer cancel()
	// In a board shell, ssh would ask for the password on the terminal and wait,
	// instead of saying that the key is refused.
	err := try(check, nil, slices.Concat(ssh, []string{"-o", "BatchMode=yes", boardLogin, "true"}))
	switch {
	case err == nil:
		return nil
	case strings.Contains(err.Error(), "Permission denied"):
		return b.injectKey(ctx, ssh)
	default:
		// The kept connection, if there is one, may be to a board that has lost
		// power since. Runs that still use it can go on; new ones connect anew.
		_ = exec.CommandContext(ctx, ssh[0], slices.Concat(ssh[1:], []string{"-O", "stop", boardLogin})...).Run()
		return err
	}
}

func (b *board) injectKey(ctx context.Context, ssh []string) error {
	key, err := os.Open(b.key + ".pub")
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()
	if err := try(ctx, key, slices.Concat([]string{"sshpass", "-p", "password"}, ssh,
		[]string{boardLogin, "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"})); err != nil {
		return fmt.Errorf("the board refuses the workspace's key, and adding it with the password of development images failed: %w", err)
	}
	_, _ = fmt.Fprintln(b.log, "SSH key injected")
	return nil
}

// try runs argv, an ssh, and returns what it said if it fails.
func try(ctx context.Context, stdin io.Reader, argv []string) error {
	// Old versions of ssh leave stderr open in the connection they keep, and
	// os/exec would wait for its end. Read it only after a failure, which
	// keeps no connection.
	said, stderr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = said.Close() }()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stderr = stdin, stderr
	err = cmd.Run()
	_ = stderr.Close()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	_ = said.SetReadDeadline(time.Now().Add(time.Second))
	output, _ := io.ReadAll(said)
	return withOutput(err.Error(), output)
}

func (b *board) powerOn(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, b.wait)
	defer cancel()
	power := exec.CommandContext(ctx, "jmp", "shell", "--lease", b.lease, "--", "j", "power", "on")
	// A child of jmp's can outlive it and hold the output.
	power.WaitDelay = time.Second
	output, err := power.CombinedOutput()
	if err != nil {
		return withOutput(err.Error(), output)
	}
	return nil
}
