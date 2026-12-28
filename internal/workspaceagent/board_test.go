package workspaceagent

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// testKeyEnv names the SSH key for the runs and shells of a test that needs one.
const testKeyEnv = "WORKSPACE_AGENT_TEST_KEY"

// TestMain lets the tests' runs start this binary the way they start the
// agent's in a workspace.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "board" {
		if key, ok := os.LookupEnv(testKeyEnv); ok {
			workspaceKey = key
		}
		os.Exit(Board(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// fakeSSH is how the helper reaches the board through a fake tunnel's port.
func fakeSSH(port string) string {
	return "ssh -p " + port + " -i /workspace/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" +
		" -o LogLevel=ERROR -o ConnectTimeout=3 -o ServerAliveInterval=10" +
		" -o ControlMaster=auto -o ControlPath=/tmp/.ssh-mux-%r@%h:%p -o ControlPersist=600"
}

// brackets is what the fake tools print for their arguments.
func brackets(args ...string) string { return "[" + strings.Join(args, "][") + "]\n" }

// fakeBoard is a directory of stand-ins for the tools that reach a board,
// which run in it and are first on PATH:
//   - jmp appends its arguments to jmp.calls. Asked to switch power, it runs
//     the script power. Otherwise it is a tunnel, with a port of its own: it
//     starts a child, appends its PID and the child's to jmp.tunnels, prints
//     its address and stays up.
//   - ssh reads its arguments like the real one, which takes options after the
//     destination too. It runs the script login for a login check, with ssh's
//     arguments as its one argument. A session prints ssh's arguments, then runs
//     its command the way sshd does, after writing it to board.command, or the
//     script session when it has none.
//   - sshpass runs the script password.
//   - rsync prints its arguments, and then what it copies where. Like the real
//     one, it copies nothing and exits 0 when all it has is a destination.
type fakeBoard struct {
	t   *testing.T
	dir string
}

func newFakeBoard(t *testing.T) fakeBoard {
	t.Helper()
	b := fakeBoard{t, t.TempDir()}
	b.script("jmp", `echo "$*" >> jmp.calls
case "$*" in *'-- j power on') exec ./power ;; esac
sleep 60 &
echo "$$ $!" >> jmp.tunnels
echo "127.0.0.1:$((41000 + $(wc -l < jmp.tunnels)))"
exec sleep 60`)
	b.script("ssh", `args=$(printf '[%s]' "$@")
for destination in 1 0; do
	while getopts p:i:o:O:tV option; do
		case $option in O|V) exit 0 ;; '?') exit 255 ;; esac
	done
	shift $((OPTIND - 1 + destination)); OPTIND=1
done
[ "$*" = true ] && exec ./login "$args"
echo $$ > ssh.pid
printf '%s\n' "$args"
[ $# = 0 ] && exec ./session
printf '%s' "$*" > board.command
exec /bin/sh -c "$*"`)
	b.script("rsync", `printf '[%s]' "$@"; echo
while getopts avzbe:-: option; do
	[ "$option" = '?' ] && exit 1
done
shift $((OPTIND - 1))
[ $# = 1 ] || echo "$1 -> $2"`)
	b.script("sshpass", "exec ./password")
	b.script("power", "touch power.on")
	b.script("login", "exit 0")
	b.script("session", "exit 0")
	b.script("password", "exit 5")
	t.Setenv("PATH", b.dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		for _, tunnel := range b.tunnels() {
			_ = syscall.Kill(-tunnel.pid, syscall.SIGKILL)
		}
	})
	return b
}

// script makes name a shell script that runs in the board's directory.
func (b fakeBoard) script(name, body string) {
	b.write(name, "#!/bin/sh\ncd "+b.dir+"\n"+body+"\n")
}

func (b fakeBoard) write(name, data string) {
	b.t.Helper()
	// Replaced, not rewritten: a script that is running cannot be written to.
	path := filepath.Join(b.dir, name)
	if err := os.WriteFile(path+".new", []byte(data), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		b.t.Fatal(err)
	}
}

// read returns the file name, which is empty until something writes it.
func (b fakeBoard) read(name string) string {
	b.t.Helper()
	data, err := os.ReadFile(filepath.Join(b.dir, name))
	if err != nil && !os.IsNotExist(err) {
		b.t.Fatal(err)
	}
	return string(data)
}

func (b fakeBoard) jmpCalls() []string {
	b.t.Helper()
	return strings.Split(strings.TrimSuffix(b.read("jmp.calls"), "\n"), "\n")
}

// fakeTunnel is a tunnel the fake jmp started.
type fakeTunnel struct{ pid, child int }

func (f fakeTunnel) gone() bool { return gone(f.pid) && gone(f.child) }

// gone reports whether pid has exited, counting a zombie as exited.
func gone(pid int) bool {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	return err != nil || strings.Contains(string(stat), ") Z ")
}

// tunnels returns the tunnels the fake jmp started, oldest first.
func (b fakeBoard) tunnels() []fakeTunnel {
	b.t.Helper()
	var tunnels []fakeTunnel
	for line := range strings.Lines(b.read("jmp.tunnels")) {
		var tunnel fakeTunnel
		if _, err := fmt.Sscan(line, &tunnel.pid, &tunnel.child); err != nil {
			b.t.Fatalf("jmp.tunnels line %q: %v", line, err)
		}
		tunnels = append(tunnels, tunnel)
	}
	return tunnels
}

// keptTunnel returns the one tunnel that was started, which must still be up.
func (b fakeBoard) keptTunnel() fakeTunnel {
	b.t.Helper()
	tunnels := b.tunnels()
	if len(tunnels) != 1 {
		b.t.Fatalf("%d tunnels started, want 1: %q", len(tunnels), b.jmpCalls())
	}
	if gone(tunnels[0].pid) || gone(tunnels[0].child) {
		b.t.Fatal("the tunnel is gone")
	}
	return tunnels[0]
}

func waitGone(t *testing.T, tunnel fakeTunnel) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !tunnel.gone(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("tunnel %+v is still up", tunnel)
		}
	}
}

// newBoardAgent returns an agent and the state directory in which a daemon
// keeps its tunnel.
func newBoardAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	// t.TempDir names its directory after the test, too long for a socket.
	stateDir, err := os.MkdirTemp("", "ado")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	listener, err := ListenTunnel(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: NewTunnel(slog.New(slog.DiscardHandler)).Handler()}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return newTestAgent(t), stateDir
}

// forTest points a command for the workspace's agent at this binary and at the
// daemon in stateDir.
func forTest(t *testing.T, command, stateDir string) string {
	t.Helper()
	binary, lease := buildcontract.ShellCommand(Binary), buildcontract.ShellCommand("--lease")
	if !strings.HasPrefix(command, binary+" ") || !strings.Contains(command, lease) {
		t.Fatalf("command %q does not run the agent with a lease", command)
	}
	command = strings.Replace(command, binary, buildcontract.ShellCommand(os.Args[0]), 1)
	return strings.Replace(command, lease, buildcontract.ShellCommand("--state-dir", stateDir, "--lease"), 1)
}

// boardRun runs command, made for the workspace's agent, and returns the
// finished run and its output.
func boardRun(t *testing.T, a *Agent, stateDir, id, command string) (Run, string) {
	t.Helper()
	create(t, a, id, forTest(t, command, stateDir), testOptions())
	run := waitFinished(t, a, id)
	return run, readAll(t, a, id)
}

func TestBoardDeployRsyncsEachArtifactThroughTheTunnel(t *testing.T) {
	board := newFakeBoard(t)
	a, stateDir := newBoardAgent(t)
	run, output := boardRun(t, a, stateDir, "deploy-1", BoardDeploy("lease-1", []buildcontract.ArtifactMapping{
		{Src: "/workspace/src/my app", Dest: "/usr/local/bin/$(x)"},
		// To rsync, these are also options.
		{Src: "-b", Dest: "it's"}, {Src: "--delete", Dest: "-b"},
	}))
	ssh := fakeSSH("41001")
	want := "+ 'rsync' '-avz' '--chmod=+x' '-e' '" + ssh + "' '--' '/workspace/src/my app' 'root@127.0.0.1:/usr/local/bin/$(x)'\n" +
		brackets("-avz", "--chmod=+x", "-e", ssh, "--", "/workspace/src/my app", "root@127.0.0.1:/usr/local/bin/$(x)") +
		"/workspace/src/my app -> root@127.0.0.1:/usr/local/bin/$(x)\n" +
		"+ 'rsync' '-avz' '--chmod=+x' '-e' '" + ssh + "' '--' '-b' 'root@127.0.0.1:it'\\''s'\n" +
		brackets("-avz", "--chmod=+x", "-e", ssh, "--", "-b", "root@127.0.0.1:it's") +
		"-b -> root@127.0.0.1:it's\n" +
		"+ 'rsync' '-avz' '--chmod=+x' '-e' '" + ssh + "' '--' '--delete' 'root@127.0.0.1:-b'\n" +
		brackets("-avz", "--chmod=+x", "-e", ssh, "--", "--delete", "root@127.0.0.1:-b") +
		"--delete -> root@127.0.0.1:-b\n" +
		"Deploy complete: 3 artifact(s)\n"
	if run.Status != statusSucceeded || output != want {
		t.Errorf("run = %+v, output:\n%s\nwant:\n%s", run, output, want)
	}
	// The run has ended, and with it everything in its process group.
	board.keptTunnel()
}

func TestBoardDeployStopsAtTheFirstRsyncThatFails(t *testing.T) {
	board := newFakeBoard(t)
	board.script("rsync", "exit 23")
	a, stateDir := newBoardAgent(t)
	run, output := boardRun(t, a, stateDir, "deploy-1", BoardDeploy("lease-1", []buildcontract.ArtifactMapping{{Src: "/a", Dest: "/a"}, {Src: "/b", Dest: "/b"}}))
	if run.ExitCode == nil || *run.ExitCode != 23 {
		t.Errorf("run = %+v, want rsync's exit code 23", run)
	}
	if strings.Contains(output, "/b") || strings.Contains(output, "Deploy complete") {
		t.Errorf("deploy went on after a failed rsync:\n%s", output)
	}
}

// ssh hands the whole command to the board's shell. The run's output is the
// command's, and so is its exit code.
func TestBoardCommandRunsOnTheBoardAndExitsWithItsCode(t *testing.T) {
	board := newFakeBoard(t)
	a, stateDir := newBoardAgent(t)
	command := `printf '[%s]' 'a b' "it's" '$(x)'; exit 7`
	run, output := boardRun(t, a, stateDir, "board-1", BoardCommand("lease-1", command))
	if run.ExitCode == nil || *run.ExitCode != 7 {
		t.Errorf("run = %+v, want the command's exit code 7", run)
	}
	want := brackets(append(strings.Fields(fakeSSH("41001"))[1:], "root@127.0.0.1", "--", command)...) + "[a b][it's][$(x)]"
	if output != want {
		t.Errorf("output:\n%s\nwant:\n%s", output, want)
	}
	board.keptTunnel()
}

// A command that starts with "-" is for the board's shell to refuse. Taken for
// an option, it would run nothing on the board, and the run could succeed.
func TestBoardCommandIsNotAnOptionOfSSH(t *testing.T) {
	for name, command := range map[string]string{
		"asks for the version": "-V",
		"sets an option":       "-oLocalCommand=reboot",
		"ends the options":     "-- reboot",
		"quoted, as caib does": "'-V'",
	} {
		t.Run(name, func(t *testing.T) {
			board := newFakeBoard(t)
			a, stateDir := newBoardAgent(t)
			run, output := boardRun(t, a, stateDir, "board-1", BoardCommand("lease-1", command))
			if got := board.read("board.command"); got != command || run.Status != statusFailed {
				t.Errorf("the board got %q, want %q; run = %+v, output:\n%s", got, command, run, output)
			}
		})
	}
}

func TestBoardRunsShareOneTunnel(t *testing.T) {
	board := newFakeBoard(t)
	a, stateDir := newBoardAgent(t)
	ids := []string{"board-1", "board-2", "board-3", "board-4"}
	for _, id := range ids {
		create(t, a, id, forTest(t, BoardCommand("lease-1", "echo restarted"), stateDir), testOptions())
	}
	for _, id := range ids {
		if run := waitFinished(t, a, id); run.Status != statusSucceeded {
			t.Errorf("run = %+v\n%s", run, readAll(t, a, id))
		}
	}
	boardRun(t, a, stateDir, "deploy-1", BoardDeploy("lease-1", []buildcontract.ArtifactMapping{{Src: "/a", Dest: "/a"}}))
	board.keptTunnel()
}

func dialBoardShell(t *testing.T, a *Agent, stateDir string) *websocket.Conn {
	t.Helper()
	return dialShellPath(t, a, "/shell?"+url.Values{"command": {forTest(t, BoardShell("lease-1"), stateDir)}}.Encode())
}

func TestBoardShellIsAnSSHSessionInTheTerminal(t *testing.T) {
	board := newFakeBoard(t)
	board.script("session", "tty; exit 6")
	a, stateDir := newBoardAgent(t)
	output, closed := readShell(t, dialBoardShell(t, a, stateDir))
	for _, want := range []string{"[-p][41001]", "[-t][root@127.0.0.1]", "/dev/pts/"} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	if closed.Code != websocket.CloseNormalClosure || closed.Text != "6" {
		t.Errorf("close = %d %q, want a normal close with exit code 6", closed.Code, closed.Text)
	}
	// The session ended by logging out; its tunnel stays for the next run.
	board.keptTunnel()
}

func TestBoardShellEndsWhenTheClientGoesAway(t *testing.T) {
	board := newFakeBoard(t)
	board.script("session", "echo board session; exec sleep 60")
	a, stateDir := newBoardAgent(t)
	conn := dialBoardShell(t, a, stateDir)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var output bytes.Buffer
	for !strings.Contains(output.String(), "board session") {
		_, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("shell read: %v\n%s", err, output.String())
		}
		output.Write(data)
	}
	_ = conn.Close()
	pid, err := strconv.Atoi(strings.TrimSpace(board.read("ssh.pid")))
	if err != nil {
		t.Fatal(err)
	}
	waitGone(t, fakeTunnel{pid, pid})
	board.keptTunnel()
}

// A flash leaves the board powered off, and nothing else on the way to it
// would turn it on. The power switch's own output only matters when it fails.
func TestBoardThatDoesNotAnswerIsPoweredOn(t *testing.T) {
	for name, test := range map[string]struct{ login, power, want string }{
		"powers on": {"[ -e power.on ] || exit 255", "echo INFO switching; touch power.on", ""},
		// The board may still be coming up.
		"cannot power on": {"[ -e power.off ] || exit 255", "touch power.off; echo 'no such command: power' >&2; exit 2",
			"Could not power the board on: exit status 2\nno such command: power\n"},
	} {
		t.Run(name, func(t *testing.T) {
			board := newFakeBoard(t)
			board.script("login", test.login)
			board.script("power", test.power)
			board.script("ssh", `for last; do :; done
case " $* " in *' -O '*) exit 0 ;; esac
[ "$last" = true ] && exec ./login
echo restarted`)
			a, stateDir := newBoardAgent(t)
			run, output := boardRun(t, a, stateDir, "board-1", BoardCommand("lease-1", "systemctl restart app"))
			want := "The board does not answer; powering it on...\n" + test.want + "restarted\n"
			if run.Status != statusSucceeded || output != want {
				t.Errorf("run = %+v, output:\n%s\nwant:\n%s", run, output, want)
			}
			if calls := board.jmpCalls(); len(calls) != 2 || calls[1] != "shell --lease lease-1 -- j power on" {
				t.Errorf("jmp calls: %q", calls)
			}
		})
	}
}

// testKey returns the path of a workspace's SSH key that has only its public
// half, which is all that the fake tools read.
func testKey(t *testing.T) string {
	t.Helper()
	key := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAA workspace\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

// testBoard is the board as a run of the daemon in stateDir reaches it, and
// what the run prints.
func testBoard(t *testing.T, stateDir string) (*board, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	return &board{agent: tunnelClient(stateDir), lease: "lease-1", key: testKey(t), wait: time.Minute, check: checkWait, log: &log}, &log
}

func TestBoardThatRefusesTheKeyIsGivenIt(t *testing.T) {
	fake := newFakeBoard(t)
	fake.script("login", "grep -q workspace authorized_keys && exit 0\necho 'root@127.0.0.1: Permission denied (publickey,password).' >&2; exit 255")
	fake.script("sshpass", `echo "$*" > sshpass.args; cat >> authorized_keys`)
	_, stateDir := newBoardAgent(t)
	b, log := testBoard(t, stateDir)
	ssh, err := b.connect(t.Context())
	if err != nil || log.String() != "SSH key injected\n" {
		t.Fatalf("connect: %v\n%s", err, log)
	}
	if got := fake.read("authorized_keys"); got != "ssh-ed25519 AAAA workspace\n" {
		t.Errorf("authorized_keys = %q", got)
	}
	want := "-p password " + strings.Join(ssh, " ") + " root@127.0.0.1 mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys\n"
	if got := fake.read("sshpass.args"); got != want {
		t.Errorf("sshpass %q, want %q", got, want)
	}
}

// In a board shell, ssh has a terminal to ask for the password on. The check
// must fail there too, not wait for an answer.
func TestFirstBoardShellGivesTheBoardTheKey(t *testing.T) {
	board := newFakeBoard(t)
	board.script("login", `grep -q workspace authorized_keys && exit 0
case "$1" in
*BatchMode=yes*) ;;
*) { printf "root@127.0.0.1's password: " > /dev/tty && read -r password < /dev/tty; } 2> /dev/null ;;
esac
echo 'root@127.0.0.1: Permission denied (publickey,password).' >&2; exit 255`)
	board.script("password", "cat >> authorized_keys")
	board.script("session", "echo board session; exit 6")
	key := testKey(t)
	t.Setenv(testKeyEnv, key)
	a, stateDir := newBoardAgent(t)
	output, closed := readShell(t, dialBoardShell(t, a, stateDir))
	if !strings.Contains(output, "SSH key injected\r\n[-p][41001][-i]["+key+"]") || !strings.HasSuffix(output, "board session\r\n") {
		t.Errorf("output:\n%s\nwant the key injected, then the session", output)
	}
	if closed.Text != "6" {
		t.Errorf("exit code %q, want the session's 6", closed.Text)
	}
	if got := board.read("authorized_keys"); got != "ssh-ed25519 AAAA workspace\n" {
		t.Errorf("authorized_keys = %q", got)
	}
	if calls := board.jmpCalls(); len(calls) != 1 {
		t.Errorf("jmp calls %q, want only the tunnel's", calls)
	}
	board.keptTunnel()
}

// The wait for a board that never answers ends with ssh's reason. The tunnel
// may be what is wrong, so the next run gets a new one.
func TestBoardThatNeverAnswersCostsItsTunnel(t *testing.T) {
	fake := newFakeBoard(t)
	fake.script("login", "echo 'Connection refused' >&2; exit 255")
	// The password can work a moment after the key did not, when the board
	// comes up in between. Only a board that refuses the key needs it.
	fake.script("password", "exit 0")
	_, stateDir := newBoardAgent(t)
	b, _ := testBoard(t, stateDir)
	b.wait = time.Second
	_, err := b.connect(t.Context())
	if err == nil || !strings.Contains(err.Error(), "timed out waiting for SSH") || !strings.Contains(err.Error(), "Connection refused") {
		t.Fatalf("err = %v, want a timeout with ssh's reason", err)
	}
	tunnels := fake.tunnels()
	if len(tunnels) != 1 {
		t.Fatalf("tunnels %+v, want 1", tunnels)
	}
	waitGone(t, tunnels[0])

	fake.script("login", "exit 0")
	if ssh, err := b.connect(t.Context()); err != nil || !slices.Contains(ssh, "41002") {
		t.Errorf("connect after that: %q, %v", ssh, err)
	}
}

// The connection a board that lost power leaves behind takes long to notice.
// A check through it must end on time, and later ones must not use it.
func TestBoardChecksDoNotWaitForADeadConnection(t *testing.T) {
	fake := newFakeBoard(t)
	fake.script("ssh", `for last; do :; done
case " $* " in *' -O stop '*) touch stopped; exit 0 ;; esac
[ -e stopped ] || exec sleep 60`)
	_, stateDir := newBoardAgent(t)
	b, _ := testBoard(t, stateDir)
	b.check = 200 * time.Millisecond
	started := time.Now()
	if _, err := b.connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Errorf("connect took %v", elapsed)
	}
}

// The lease can end while a run waits for the board. The run says so at once.
func TestBoardWaitEndsWithItsTunnel(t *testing.T) {
	fake := newFakeBoard(t)
	fake.script("jmp", `case "$*" in *'-- j power on') exec ./power ;; esac
echo "$$ $$" >> jmp.tunnels
echo 127.0.0.1:41001
while [ ! -e ended ]; do sleep 0.1; done
echo 'Error: lease lease-1 has already ended' >&2; exit 1`)
	fake.script("login", "exit 255")
	fake.script("power", "touch ended")
	_, stateDir := newBoardAgent(t)
	b, _ := testBoard(t, stateDir)
	started := time.Now()
	_, err := b.connect(t.Context())
	want := "the tunnel to the board exited with code 1\nError: lease lease-1 has already ended"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Errorf("connect took %v", elapsed)
	}
}

func TestBoardRefusesArgumentsTheBuildAPIDoesNotSend(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"reboot", "--lease", "lease-1"},
		{"shell"},
		{"shell", "--lease", "lease-1", "extra"},
		{"command", "--lease", "lease-1"},
		{"deploy", "--lease", "lease-1"},
		{"deploy", "--lease", "lease-1", "/a"},
	} {
		if code := Board(args); code != 1 {
			t.Errorf("Board(%q) = %d, want 1", args, code)
		}
	}
}
