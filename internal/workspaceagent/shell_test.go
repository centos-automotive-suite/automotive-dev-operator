package workspaceagent

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func dialShell(t *testing.T, a *Agent) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(a.Handler("secret", nil))
	t.Cleanup(server.Close)
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/shell",
		http.Header{"Authorization": {"Bearer secret"}})
	if err != nil {
		t.Fatalf("dial shell: %v (%v)", err, resp)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// readShell collects output until the shell closes the connection, and
// returns it with the close.
func readShell(t *testing.T, conn *websocket.Conn) (string, *websocket.CloseError) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var output bytes.Buffer
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			closeErr, ok := err.(*websocket.CloseError)
			if !ok {
				t.Fatalf("shell read: %v\n%s", err, output.String())
			}
			return output.String(), closeErr
		}
		output.Write(data)
	}
}

func TestShellRunsInATerminalOfTheClientsSizeAndReportsItsExitCode(t *testing.T) {
	a := newTestAgent(t)
	conn := dialShell(t, a)
	size, _ := json.Marshal(buildcontract.WorkspaceShellSize{Cols: 123, Rows: 45})
	if err := conn.WriteMessage(websocket.TextMessage, size); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("stty size; tty; pwd; exit 3\n")); err != nil {
		t.Fatal(err)
	}
	output, closed := readShell(t, conn)
	for _, want := range []string{"45 123", "/dev/pts/", a.workdir} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	if closed.Code != websocket.CloseNormalClosure || closed.Text != "3" {
		t.Errorf("close = %d %q, want a normal close with exit code 3", closed.Code, closed.Text)
	}
}

// The shell's terminal is the client's, whatever terminal the agent's
// environment names.
func TestShellNamesAnXtermTerminal(t *testing.T) {
	t.Setenv("TERM", "dumb")
	conn := dialShell(t, newTestAgent(t))
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("echo \"term=$TERM count=$(env | grep -c ^TERM=)\"; exit\n")); err != nil {
		t.Fatal(err)
	}
	if output, _ := readShell(t, conn); !strings.Contains(output, "term=xterm-256color count=1") {
		t.Errorf("output lacks a single TERM=xterm-256color:\n%s", output)
	}
}

func TestShellEndsWhenTheClientGoesAway(t *testing.T) {
	a := newTestAgent(t)
	conn := dialShell(t, a)
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("echo pid=$$\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var output bytes.Buffer
	pid := 0
	for pid == 0 {
		_, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("shell read: %v\n%s", err, output.String())
		}
		output.Write(data)
		// The terminal echoes the command line too; wait for the answer.
		if m := regexp.MustCompile(`pid=(\d+)\r?\n`).FindStringSubmatch(output.String()); m != nil {
			pid, _ = strconv.Atoi(m[1])
		}
	}
	_ = conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the shell outlived its connection")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Typing into a shell that is not reading fills its terminal, and the agent
// stops reading the client until the shell reads. A client that goes away then
// is noticed when output to it fails, and its shell ends.
func TestShellEndsWhenTheClientGoesAwayWhileItsTerminalIsFull(t *testing.T) {
	conn := dialShell(t, newTestAgent(t))
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("echo pid=$$; while :; do echo tick; sleep 0.1; done\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var output bytes.Buffer
	pid := 0
	for pid == 0 {
		_, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("shell read: %v\n%s", err, output.String())
		}
		output.Write(data)
		if m := regexp.MustCompile(`pid=(\d+)\r?\n`).FindStringSubmatch(output.String()); m != nil {
			pid, _ = strconv.Atoi(m[1])
		}
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	// Whole lines, which the terminal keeps until the shell reads them, well
	// past what it holds.
	line := append(bytes.Repeat([]byte("x"), 1023), '\n')
	for range 1024 {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if conn.WriteMessage(websocket.BinaryMessage, line) != nil {
			break
		}
	}
	_ = conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the shell outlived its connection")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// pipeListener accepts the connections sent to it.
type pipeListener chan net.Conn

func (l pipeListener) Accept() (net.Conn, error) {
	if conn, ok := <-l; ok {
		return conn, nil
	}
	return nil, net.ErrClosed
}
func (l pipeListener) Close() error   { return nil }
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// dialUnbufferedShell opens a shell over a connection without buffers, so what
// the client has not read yet is still the agent's to send.
func dialUnbufferedShell(t *testing.T, a *Agent) *websocket.Conn {
	t.Helper()
	client, server := net.Pipe()
	listener := make(pipeListener, 1)
	listener <- server
	t.Cleanup(func() { close(listener) })
	go func() { _ = http.Serve(listener, a.Handler("secret", nil)) }()
	dialer := websocket.Dialer{NetDial: func(string, string) (net.Conn, error) { return client, nil }}
	conn, _, err := dialer.Dial("ws://agent/shell", http.Header{"Authorization": {"Bearer secret"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// A client that is slow to read gets all the shell wrote before it exited,
// and a background job that keeps the terminal open does not keep the
// connection open, whether or not it writes.
func TestShellSendsItsWholeOutputToASlowClient(t *testing.T) {
	for name, holder := range map[string]string{
		"no background job":       "",
		"silent background job":   leaveHolder("exec sleep 60") + "; ",
		"flooding background job": leaveHolder("sleep 0.2; exec yes") + "; ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newTestAgent(t)
			conn := dialUnbufferedShell(t, a)
			if holder != "" {
				defer killHolder(t, a.workdir)
			}
			if err := conn.WriteMessage(websocket.BinaryMessage, []byte("echo last; "+holder+"exit 3\n")); err != nil {
				t.Fatal(err)
			}
			// Past shellDrain after the exit, and before the agent gives up on
			// the client.
			time.Sleep(shellDrain + 300*time.Millisecond)
			output, closed := readShell(t, conn)
			if !strings.Contains(output, "last\r\n") || closed.Code != websocket.CloseNormalClosure || closed.Text != "3" {
				t.Errorf("close = %d %q after %d bytes, want exit code 3 after all output:\n%.300s", closed.Code, closed.Text, len(output), output)
			}
		})
	}
}

func TestShellRequiresTheToken(t *testing.T) {
	server := httptest.NewServer(newTestAgent(t).Handler("secret", nil))
	defer server.Close()
	_, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/shell", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("shell without a token: %v %v", err, resp)
	}
}

// After the shell exits, a client that stops reading must not keep the agent
// writing to it forever: here a background job floods the terminal and the
// client never reads.
func TestShellGivesUpOnAClientThatStopsReading(t *testing.T) {
	handler := newTestAgent(t).Handler("secret", nil)
	returned := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		close(returned)
	}))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/shell",
		http.Header{"Authorization": {"Bearer secret"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("yes & exit 2\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the shell handler is still writing to a client that does not read")
	}
}
