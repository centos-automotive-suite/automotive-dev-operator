package workspaceagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// boardWait bounds each wait on the way to the board: for the tunnel to
	// open, for the power switch, and for SSH to answer.
	boardWait = time.Minute
	// tunnelOutputBytes is how much of a tunnel's last output is kept to
	// explain its end.
	tunnelOutputBytes = 4 << 10
	// tunnelSocket is where runs ask for the tunnel, in the state directory.
	tunnelSocket = "tunnel.sock"
)

// Tunnel keeps a workspace's way to its board. The board is behind the
// Jumpstarter lab network and not routable from the workspace pod, so SSH goes
// through a local port that jmp forwards to it through the workspace's lease.
// That takes seconds to open, so all runs share one tunnel, which belongs to
// the agent and not to the run that needed it first.
type Tunnel struct {
	log  *slog.Logger
	wait time.Duration
	// turn is held by whoever uses state. Unlike for a mutex, a run that is
	// cancelled can stop waiting for it.
	turn   chan struct{}
	state  tunnelState
	opened int
}

// tunnelState is noTunnel or openTunnel. Opening is not a state, because
// nobody could see it: ensure holds its turn until the tunnel is open or gone.
type tunnelState interface{ isTunnelState() }

type noTunnel struct{}

type openTunnel struct {
	id      int
	lease   string
	port    string
	process *tunnelProcess
}

func (noTunnel) isTunnelState()   {}
func (openTunnel) isTunnelState() {}

// NewTunnel returns a Tunnel that opens when a run first asks for it.
func NewTunnel(log *slog.Logger) *Tunnel {
	return &Tunnel{log: log, wait: boardWait, turn: make(chan struct{}, 1), state: noTunnel{}}
}

// ensure returns a tunnel through lease: the open one, or a new one when that
// has exited or goes through another lease, which may be for another board.
func (t *Tunnel) ensure(ctx context.Context, lease string) (openTunnel, error) {
	select {
	case t.turn <- struct{}{}:
		defer func() { <-t.turn }()
	case <-ctx.Done():
		return openTunnel{}, ctx.Err()
	}
	switch state := t.state.(type) {
	case openTunnel:
		if state.lease == lease && state.process.running() {
			return state, nil
		}
		state.process.stop()
		t.state = noTunnel{}
	case noTunnel:
	}
	open, err := t.open(ctx, lease)
	if err != nil {
		return openTunnel{}, err
	}
	t.state = open
	return open, nil
}

// drop stops tunnel id, unless it has been replaced since.
func (t *Tunnel) drop(id int) {
	t.turn <- struct{}{}
	defer func() { <-t.turn }()
	switch state := t.state.(type) {
	case openTunnel:
		if state.id == id {
			state.process.stop()
			t.state = noTunnel{}
		}
	case noTunnel:
	}
}

// open starts a tunnel and returns it once it is open. A tunnel that does not
// open is gone when open returns.
func (t *Tunnel) open(ctx context.Context, lease string) (openTunnel, error) {
	process, err := startTunnel(lease, t.log)
	if err != nil {
		return openTunnel{}, err
	}
	select {
	case port := <-process.port:
		t.opened++
		t.log.Info("Opened a tunnel to the board", "tunnel", t.opened, "lease", lease, "port", port)
		return openTunnel{id: t.opened, lease: lease, port: port, process: process}, nil
	case <-process.ended:
		return openTunnel{}, process.err
	case <-time.After(t.wait):
		process.stop()
		return openTunnel{}, withOutput("timed out waiting for the tunnel to the board", process.output)
	case <-ctx.Done():
		process.stop()
		return openTunnel{}, ctx.Err()
	}
}

// tunnelProcess is a jmp that forwards a port to the board, and what it
// started.
type tunnelProcess struct {
	pid int
	// port gets the forwarded port once jmp listens on it.
	port chan string
	// ended closes once nothing of the tunnel runs. output, the last it said,
	// and err, which says how it exited, are set before.
	ended  chan struct{}
	output []byte
	err    error
}

// startTunnel forwards a port the OS picks. forward-tcp shares a port that is
// taken instead of failing, so a fixed one could lead to another board.
func startTunnel(lease string, log *slog.Logger) (*tunnelProcess, error) {
	jmp, err := exec.LookPath("jmp")
	if err != nil {
		return nil, err
	}
	pid, output, exited, err := startCommand([]string{jmp, "shell", "--lease", lease, "--", "j", "tcp", "forward-tcp", "--address", "127.0.0.1", "0"}, "/")
	if err != nil {
		return nil, err
	}
	p := &tunnelProcess{pid: pid, port: make(chan string, 1), ended: make(chan struct{})}
	go func() {
		p.watch(output, exited)
		log.Info("The tunnel to the board ended", "lease", lease, "reason", p.err)
	}()
	return p, nil
}

func (p *tunnelProcess) watch(output *os.File, exited <-chan syscall.WaitStatus) {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		p.read(output)
	}()
	status := <-exited
	// The forwarder is a child of jmp and may outlive it.
	signalGroup(p.pid, syscall.SIGKILL)
	select {
	case <-drained:
	case <-time.After(time.Second):
		_ = output.Close()
		<-drained
	}
	_ = output.Close()
	p.err = withOutput(fmt.Sprintf("the tunnel to the board exited with code %d", exitCode(status)), p.output)
	close(p.ended)
}

// tunnelAddress is the line in which forward-tcp says where it listens.
var tunnelAddress = regexp.MustCompile(`(?m)^127\.0\.0\.1:([0-9]+)\n`)

// read takes the port from jmp's output and keeps the end of the rest, until
// the output ends.
func (p *tunnelProcess) read(output io.Reader) {
	buf := make([]byte, tunnelOutputBytes)
	for {
		n, err := output.Read(buf)
		p.output = append(p.output, buf[:n]...)
		if m := tunnelAddress.FindSubmatchIndex(p.output); m != nil {
			p.port <- string(p.output[m[2]:m[3]])
			p.output = p.output[m[1]:]
		}
		p.output = p.output[max(0, len(p.output)-tunnelOutputBytes):]
		if err != nil {
			return
		}
	}
}

func (p *tunnelProcess) running() bool {
	select {
	case <-p.ended:
		return false
	default:
		return true
	}
}

// stop kills the tunnel and returns once it is gone.
func (p *tunnelProcess) stop() {
	if p.running() {
		signalGroup(p.pid, syscall.SIGKILL)
	}
	<-p.ended
}

// withOutput is an error that says what went wrong, and then what the command
// that failed said about it, if anything.
func withOutput(what string, output []byte) error {
	return errors.New(strings.TrimSpace(what + "\n" + string(output)))
}

// ListenTunnel listens where runs ask for the tunnel: on a socket in stateDir,
// which only the agent's user can enter. The caller holds the agent lock for
// stateDir, so a socket that is already there belonged to an agent that died.
func ListenTunnel(stateDir string) (net.Listener, error) {
	path := filepath.Join(stateDir, tunnelSocket)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", path)
}

// tunnelMessage is a line of the answer to POST /tunnel. The first names the
// open tunnel. The answer goes on for as long as the run listens, and the
// second line says why the tunnel ended, if it does.
type tunnelMessage struct {
	ID    int    `json:"id,omitempty"`
	Port  string `json:"port,omitempty"`
	Ended string `json:"ended,omitempty"`
}

// Handler serves the tunnel to the agent's runs, on ListenTunnel's socket.
func (t *Tunnel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tunnel", func(w http.ResponseWriter, r *http.Request) {
		open, err := t.ensure(r.Context(), r.URL.Query().Get("lease"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, tunnelMessage{ID: open.id, Port: open.port})
		_ = http.NewResponseController(w).Flush()
		select {
		case <-open.process.ended:
			_ = json.NewEncoder(w).Encode(tunnelMessage{Ended: open.process.err.Error()})
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("DELETE /tunnel/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			writeError(w, apiError(http.StatusBadRequest, "invalid tunnel ID"))
			return
		}
		t.drop(id)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// tunnelClient returns a client for the Handler of the agent whose state is in
// stateDir.
func tunnelClient(stateDir string) *Client {
	return &Client{base: "http://agent", http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(stateDir, tunnelSocket))
		},
	}}}
}
