package workspaceagent

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/unix"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

const (
	// shellDrain is how long output may still arrive after the shell exits,
	// before background jobs that keep the terminal open are cut off, and how
	// long a client that is behind then gets to take each write.
	shellDrain = time.Second
	// shellHangup is how long a shell gets to exit after its client goes away.
	shellHangup = 5 * time.Second
)

var shellUpgrader = websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096}

// handleShell runs an interactive /bin/sh in a terminal for the websocket's
// lifetime. The protocol is described at buildcontract.WorkspaceShellSize.
func (a *Agent) handleShell(w http.ResponseWriter, r *http.Request) {
	terminal, tty, err := openTerminal()
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = terminal.Close() }()
	// The terminal is the client's, not one the agent's environment names.
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "TERM=") })
	pid, exited, err := startProcess([]string{"/bin/sh"}, &syscall.ProcAttr{
		Dir:   a.workdir,
		Env:   append(env, "TERM=xterm-256color"),
		Files: []uintptr{tty.Fd(), tty.Fd(), tty.Fd()},
		Sys:   &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0},
	})
	_ = tty.Close()
	if err != nil {
		writeError(w, err)
		return
	}
	conn, err := shellUpgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade has answered the request.
		hangUp(terminal, pid, exited)
		return
	}
	defer func() { _ = conn.Close() }()
	conn.SetReadLimit(buildcontract.MaxWorkspaceShellMessageBytes)

	// gone closes once reading from the client or writing to it fails. Reads
	// alone miss a client that leaves while the input relay waits for the
	// shell to read what it typed.
	gone := make(chan struct{})
	var leaving sync.Once
	leave := func() { leaving.Do(func() { close(gone) }) }
	// The output relay is the only writer of data messages, and control
	// messages may be written alongside it, so writes need no lock.
	output := make(chan struct{})
	go func() {
		defer close(output)
		buf := make([]byte, 32<<10)
		for {
			n, err := terminal.Read(buf)
			if n > 0 {
				if conn.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
					leave()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer leave()
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if kind == websocket.TextMessage {
				var size buildcontract.WorkspaceShellSize
				if json.Unmarshal(data, &size) == nil {
					resizeTerminal(terminal, size)
				}
				continue
			}
			// Once the shell ends, writes fail and drop the keystrokes; reading
			// goes on so the client's close is still answered.
			_, _ = terminal.Write(data)
		}
	}()
	// stopOutput ends the output relay, whose next read of the terminal fails.
	// A client that does not read is cut off, since nothing else would end a
	// write to it.
	stopOutput := func() {
		_ = terminal.SetReadDeadline(time.Now())
		select {
		case <-output:
		case <-time.After(shellDrain):
			_ = conn.Close()
			<-output
		}
	}

	select {
	case status := <-exited:
		select {
		case <-output:
		case <-time.After(shellDrain):
			// Either a background job keeps the terminal open, or the client is
			// slow and the terminal still holds what the shell wrote.
			stopOutput()
			_ = conn.SetWriteDeadline(time.Now().Add(shellDrain))
			_ = conn.WriteMessage(websocket.BinaryMessage, heldOutput(terminal))
		}
		_ = terminal.Close()
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, strconv.Itoa(exitCode(status))), time.Now().Add(time.Second))
		select {
		case <-gone:
		case <-time.After(time.Second):
		}
	case <-gone:
		hangUp(terminal, pid, exited)
		stopOutput()
	}
}

// hangUp ends a shell whose client is gone, the way closing a terminal does,
// and kills it if it lingers. Background jobs that ignore the hangup, such as
// ones started with nohup, keep running.
func hangUp(terminal *os.File, pid int, exited <-chan syscall.WaitStatus) {
	_ = terminal.Close()
	signalGroup(pid, syscall.SIGHUP)
	select {
	case <-exited:
	case <-time.After(shellHangup):
		_ = syscall.Kill(pid, syscall.SIGKILL)
		<-exited
	}
}

// openTerminal opens a pseudo-terminal and returns its controlling side, which
// reads and writes without blocking a thread, and the terminal for the shell.
func openTerminal() (*os.File, *os.File, error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	terminal := os.NewFile(uintptr(fd), "/dev/ptmx")
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		_ = terminal.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		_ = terminal.Close()
		return nil, nil, err
	}
	tty, err := os.OpenFile("/dev/pts/"+strconv.FormatUint(uint64(n), 10), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = terminal.Close()
		return nil, nil, err
	}
	return terminal, tty, nil
}

// heldOutput returns the output a terminal holds, without waiting for more. A
// terminal holds about 20 KiB, so what a background job keeps writing does not
// push out anything written before it.
func heldOutput(terminal *os.File) []byte {
	held := make([]byte, buildcontract.MaxWorkspaceShellMessageBytes)
	raw, err := terminal.SyscallConn()
	if err != nil {
		return nil
	}
	size := 0
	_ = raw.Control(func(fd uintptr) {
		for size < len(held) {
			n, err := unix.Read(int(fd), held[size:])
			if err != nil || n == 0 {
				return
			}
			size += n
		}
	})
	return held[:size]
}

func resizeTerminal(terminal *os.File, size buildcontract.WorkspaceShellSize) {
	raw, err := terminal.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: size.Rows, Col: size.Cols})
	})
}
