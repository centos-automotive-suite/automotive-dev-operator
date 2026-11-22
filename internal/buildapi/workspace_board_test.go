//go:build linux

package buildapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// fakeBoardSSH replaces fakeDeployTools' ssh with one that answers the
// tunnel's wait for SSH and the closing of its connection, and otherwise acts
// as the board: it records its PID, prints its arguments in brackets, then
// runs session for an SSH session without a command, or runs the command with
// /bin/sh -c the way sshd does.
func fakeBoardSSH(t *testing.T, tools, session string) {
	t.Helper()
	script := "#!/bin/sh\nfor last; do :; done\n" +
		"case \" $* \" in *\" -O exit \"*) exit 0 ;; esac\n" +
		"if [ \"$last\" = true ]; then exit 0; fi\n" +
		"echo $$ > " + filepath.Join(tools, "ssh.pid") + "\n" +
		"printf '[%s]' \"$@\"; echo\n" +
		"if [ \"$last\" = root@127.0.0.1 ]; then\n:\n" + session + "\nfi\n" +
		"exec /bin/sh -c \"$last\"\n"
	if err := os.WriteFile(filepath.Join(tools, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceBoardCommandRunsOnTheBoardAndExitsWithItsCode(t *testing.T) {
	tools := fakeDeployTools(t, 0)
	fakeBoardSSH(t, tools, "")
	api, _ := deployTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	command := `printf '[%s]' 'a b' "it's" '$(x)'; exit 7`
	run, err := api.BoardCommandWorkspace(ctx, "dev", buildcontract.WorkspaceBoardRequest{ID: "board-1", Command: command})
	if err != nil || run.ID != "board-1" {
		t.Fatalf("board command: %+v, %v", run, err)
	}
	output, stream := followDeploy(t, api, "board-1")
	if stream.Trailers.Get("X-Run-Status") != "Failed" || stream.Trailers.Get("X-Run-Exit-Code") != "7" {
		t.Errorf("trailers = %v, want Failed with exit code 7\n%s", stream.Trailers, output)
	}
	// ssh reaches the board through the port the tunnel printed, and hands
	// the whole command to the board's shell.
	for _, want := range []string{"[-p][" + fakeTunnelPort + "]", "[root@127.0.0.1][" + command + "]", "[a b][it's][$(x)]"} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	waitTunnelGone(t, tools)
}

// The board command must be valid and fit the run command limit once wrapped
// with the tunnel, and the workspace must have a lease; otherwise nothing
// starts.
func TestWorkspaceBoardCommandRefusesBadRequests(t *testing.T) {
	for name, test := range map[string]struct {
		lease string
		req   buildcontract.WorkspaceBoardRequest
		want  string
	}{
		"no lease":         {"", buildcontract.WorkspaceBoardRequest{Command: "true"}, "no Jumpstarter lease associated with this workspace"},
		"empty command":    {"lease-1", buildcontract.WorkspaceBoardRequest{Command: " "}, "command is required"},
		"NUL":              {"lease-1", buildcontract.WorkspaceBoardRequest{Command: "a\x00b"}, "NUL"},
		"invalid ID":       {"lease-1", buildcontract.WorkspaceBoardRequest{ID: "../x", Command: "true"}, "invalid run ID"},
		"too long wrapped": {"lease-1", buildcontract.WorkspaceBoardRequest{Command: strings.Repeat("x", buildcontract.MaxWorkspaceRunCommandBytes-100)}, "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			api, agentRequests := deployTestClient(t, test.lease)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := api.BoardCommandWorkspace(ctx, "dev", test.req)
			var response buildapiclient.HTTPError
			if !errors.As(err, &response) || response.HTTPStatusCode() != http.StatusBadRequest || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("board command: %v, want a 400 saying %q", err, test.want)
			}
			if n := agentRequests(); n != 0 {
				t.Errorf("the agent got %d requests", n)
			}
		})
	}
}

// readBoardSession collects a board session's output until it closes, or
// until it prints until, and returns it with the close, if any.
func readBoardSession(t *testing.T, conn *websocket.Conn, until string) (string, *websocket.CloseError) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var output bytes.Buffer
	for until == "" || !strings.Contains(output.String(), until) {
		_, data, err := conn.ReadMessage()
		var closed *websocket.CloseError
		if errors.As(err, &closed) {
			return output.String(), closed
		}
		if err != nil {
			t.Fatalf("board session read: %v\n%s", err, output.String())
		}
		output.Write(data)
	}
	return output.String(), nil
}

func TestWorkspaceBoardShellRunsSSHInATerminalAndReportsItsExitCode(t *testing.T) {
	tools := fakeDeployTools(t, 0)
	fakeBoardSSH(t, tools, "tty; exit 6")
	api, _ := deployTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := api.BoardShellWorkspace(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	output, closed := readBoardSession(t, conn, "")
	if closed.Code != websocket.CloseNormalClosure || closed.Text != "6" {
		t.Errorf("close = %d %q, want a normal close with exit code 6", closed.Code, closed.Text)
	}
	for _, want := range []string{"[-p][" + fakeTunnelPort + "]", "[-t][root@127.0.0.1]", "/dev/pts/"} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	// The session ended by logging out of the board.
	waitTunnelGone(t, tools)
}

func TestWorkspaceBoardShellStopsTheTunnelWhenTheClientGoesAway(t *testing.T) {
	tools := fakeDeployTools(t, 0)
	fakeBoardSSH(t, tools, "echo board session; exec sleep 60")
	api, _ := deployTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := api.BoardShellWorkspace(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if output, closed := readBoardSession(t, conn, "board session"); closed != nil {
		t.Fatalf("the session ended early with %v:\n%s", closed, output)
	}
	_ = conn.Close()
	waitTunnelGone(t, tools)
	pidText, err := os.ReadFile(filepath.Join(tools, "ssh.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(pidText)))
	deadline := time.Now().Add(5 * time.Second)
	for !gone(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the SSH session outlived its client")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestWorkspaceBoardShellWithoutALeaseStartsNothing(t *testing.T) {
	api, agentRequests := deployTestClient(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := api.BoardShellWorkspace(ctx, "dev")
	var response buildapiclient.HTTPError
	if !errors.As(err, &response) || response.HTTPStatusCode() != http.StatusBadRequest {
		t.Fatalf("board shell without a lease: %v, want a 400", err)
	}
	if n := agentRequests(); n != 0 {
		t.Errorf("the agent got %d requests", n)
	}
}
