//go:build linux

package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/unix"
)

// A command after -- reaches the board quoted the way exec quotes it, as a
// run that the CLI follows and whose exit code it exits with.
func TestWorkspaceBoardCommandFollowsItsRunAndExitsWithItsCode(t *testing.T) {
	if os.Getenv("CAIB_BOARD_EXIT_HELPER") == "1" {
		cmd := NewWorkspaceCmd(nil)
		cmd.SetArgs([]string{"board", "dev", "--server", os.Getenv("CAIB_RUN_TEST_SERVER"), "--token", "test-token",
			"--", "systemctl", "restart", "my app", "it's"})
		if err := cmd.Execute(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(99)
		}
		return
	}
	var id string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			var request struct {
				ID      string `json:"id"`
				Command string `json:"command"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if r.URL.Path != "/v1/workspaces/dev/board" || request.ID == "" || request.Command != `'systemctl' 'restart' 'my app' 'it'\''s'` {
				t.Errorf("invalid board request to %s: %+v", r.URL.Path, request)
			}
			id = request.ID
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprintf(w, `{"id":%q,"status":"Running"}`, id)
		case strings.HasSuffix(r.URL.Path, "/logs"):
			_, _ = io.WriteString(w, "restarted\n")
		default:
			_, _ = fmt.Fprintf(w, `{"id":%q,"status":"Failed","exitCode":3,"logBytes":10}`, id)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkspaceBoardCommandFollowsItsRunAndExitsWithItsCode$")
	cmd.Env = append(os.Environ(), "CAIB_BOARD_EXIT_HELPER=1", "CAIB_RUN_TEST_SERVER="+server.URL)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 || string(output) != "restarted\n" {
		t.Fatalf("CLI exit: %v, stdout=%q stderr=%q", err, output, stderr.String())
	}
	if !strings.Contains(stderr.String(), "caib workspace exec dev --run "+id) {
		t.Errorf("stderr lacks how to reattach:\n%s", stderr.String())
	}
}

// Without a command, the CLI relays its terminal to a session on the board and
// exits with the session's exit code.
func TestWorkspaceBoardWithoutACommandOpensASessionOnTheBoard(t *testing.T) {
	if os.Getenv("CAIB_BOARD_SHELL_HELPER") == "1" {
		cmd := NewWorkspaceCmd(nil)
		cmd.SetArgs([]string{"board", "dev", "--server", os.Getenv("CAIB_RUN_TEST_SERVER"), "--token", "test-token"})
		if err := cmd.Execute(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(99)
		}
		return
	}
	requests := make(chan string, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.URL.Path
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// The terminal's size comes first.
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Error(err)
			return
		}
		_ = conn.WriteMessage(websocket.BinaryMessage, []byte("board session\r\n"))
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "6"))
		_, _, _ = conn.ReadMessage()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkspaceBoardWithoutACommandOpensASessionOnTheBoard$")
	cmd.Env = append(os.Environ(), "CAIB_BOARD_SHELL_HELPER=1", "CAIB_RUN_TEST_SERVER="+server.URL)
	cmd.Stdin = openTestTerminal(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 6 || !strings.Contains(string(output), "board session") {
		t.Fatalf("CLI exit: %v, stdout=%q stderr=%q", err, output, stderr.String())
	}
	if request := <-requests; request != "GET /v1/workspaces/dev/board" {
		t.Errorf("request = %q, want the board websocket", request)
	}
}

// openTestTerminal opens a pseudo-terminal and returns its terminal side, for
// a CLI that needs a terminal on stdin.
func openTestTerminal(t *testing.T) *os.File {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ptmx.Close() })
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile("/dev/pts/"+strconv.FormatUint(uint64(n), 10), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = terminal.Close() })
	return terminal
}
