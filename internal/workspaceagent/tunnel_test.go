package workspaceagent

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newTestTunnel() *Tunnel { return NewTunnel(slog.New(slog.DiscardHandler)) }

func ensureTunnel(t *testing.T, tunnel *Tunnel, lease string) openTunnel {
	t.Helper()
	open, err := tunnel.ensure(t.Context(), lease)
	if err != nil {
		t.Fatalf("ensure(%q): %v", lease, err)
	}
	return open
}

func TestTunnelIsKeptForItsLease(t *testing.T) {
	board := newFakeBoard(t)
	tunnel := newTestTunnel()

	first := ensureTunnel(t, tunnel, "lease-1")
	if first.port != "41001" {
		t.Errorf("port = %q, want the one jmp printed", first.port)
	}
	if again := ensureTunnel(t, tunnel, "lease-1"); again != first {
		t.Errorf("tunnel %+v replaced %+v", again, first)
	}
	board.keptTunnel()
	// The tunnel listens on a port the OS picks, for the workspace alone.
	if calls := board.jmpCalls(); !slices.Equal(calls, []string{"shell --lease lease-1 -- j tcp forward-tcp --address 127.0.0.1 0"}) {
		t.Errorf("jmp calls: %q", calls)
	}
}

// Requests that come together wait for one tunnel instead of each opening one.
func TestTunnelIsSharedByRequestsThatComeTogether(t *testing.T) {
	board := newFakeBoard(t)
	tunnel := newTestTunnel()
	errs := make(chan error, 4)
	for range cap(errs) {
		go func() {
			_, err := tunnel.ensure(t.Context(), "lease-1")
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	board.keptTunnel()
}

// A workspace's lease can change while it runs, and with it the board.
func TestTunnelIsReplacedForAnotherLease(t *testing.T) {
	board := newFakeBoard(t)
	tunnel := newTestTunnel()
	ensureTunnel(t, tunnel, "lease-1")
	old := board.keptTunnel()

	second := ensureTunnel(t, tunnel, "lease-2")
	waitGone(t, old)
	if calls := board.jmpCalls(); len(calls) != 2 || !strings.Contains(calls[1], "--lease lease-2 ") {
		t.Errorf("jmp calls: %q", calls)
	}
	if again := ensureTunnel(t, tunnel, "lease-2"); again != second {
		t.Errorf("tunnel %+v replaced %+v", again, second)
	}
}

func TestTunnelIsReplacedOnceItExited(t *testing.T) {
	board := newFakeBoard(t)
	tunnel := newTestTunnel()
	first := ensureTunnel(t, tunnel, "lease-1")
	old := board.keptTunnel()
	// Only jmp itself: what it started must go with it.
	if err := syscall.Kill(old.pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitGone(t, old)
	<-first.process.ended

	if second := ensureTunnel(t, tunnel, "lease-1"); second.port == first.port || second.id == first.id {
		t.Errorf("tunnel %+v is the one that exited, %+v", second, first)
	}
	if tunnels := board.tunnels(); len(tunnels) != 2 || tunnels[1].gone() {
		t.Errorf("tunnels %+v", tunnels)
	}
}

// A tunnel that does not open fails its request with what jmp said, and is not
// kept.
func TestTunnelThatDoesNotOpenSaysWhy(t *testing.T) {
	for name, test := range map[string]struct {
		jmp  string
		wait time.Duration
		want string
	}{
		"exits": {"echo 'Error: lease lease-1 has already ended' >&2; exit 3", time.Minute, "the tunnel to the board exited with code 3\nError: lease lease-1 has already ended"},
		"hangs": {"echo connecting >&2; echo \"$$ $$\" >> jmp.tunnels; exec sleep 60", 2 * time.Second, "timed out waiting for the tunnel to the board\nconnecting"},
	} {
		t.Run(name, func(t *testing.T) {
			board := newFakeBoard(t)
			working := board.read("jmp")
			board.script("jmp", test.jmp)
			tunnel := newTestTunnel()
			tunnel.wait = test.wait

			_, err := tunnel.ensure(t.Context(), "lease-1")
			if err == nil || err.Error() != test.want {
				t.Fatalf("err = %v, want %q", err, test.want)
			}
			for _, old := range board.tunnels() {
				waitGone(t, old)
			}
			tunnel.wait = time.Minute
			board.write("jmp", working)
			ensureTunnel(t, tunnel, "lease-1")
		})
	}
}

// A run that is cancelled takes the tunnel it was opening with it, and a run
// that waits for another's tunnel can be cancelled too.
func TestTunnelRequestsEndWhenTheirRunGoesAway(t *testing.T) {
	board := newFakeBoard(t)
	working := board.read("jmp")
	board.script("jmp", "echo \"$$ $$\" >> jmp.tunnels; exec sleep 60")
	tunnel := newTestTunnel()
	request := func() (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() {
			_, err := tunnel.ensure(ctx, "lease-1")
			result <- err
		}()
		return cancel, result
	}
	cancelOpening, opening := request()
	for deadline := time.Now().Add(15 * time.Second); len(board.tunnels()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no tunnel was started")
		}
	}
	cancelWaiting, waiting := request()
	cancelWaiting()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Errorf("waiting request: %v", err)
	}
	old := board.keptTunnel()
	cancelOpening()
	if err := <-opening; !errors.Is(err, context.Canceled) {
		t.Errorf("opening request: %v", err)
	}
	waitGone(t, old)

	board.write("jmp", working)
	ensureTunnel(t, tunnel, "lease-1")
}

// A run may only drop the tunnel it used, not one that another run opened
// since.
func TestTunnelDropNamesTheTunnel(t *testing.T) {
	board := newFakeBoard(t)
	tunnel := newTestTunnel()
	first := ensureTunnel(t, tunnel, "lease-1")
	old := board.keptTunnel()
	tunnel.drop(first.id)
	waitGone(t, old)

	second := ensureTunnel(t, tunnel, "lease-1")
	tunnel.drop(first.id)
	if again := ensureTunnel(t, tunnel, "lease-1"); again != second {
		t.Errorf("dropping tunnel %d dropped tunnel %d", first.id, second.id)
	}
}

// The tunnel outlives the runs that use it, so it must not keep the workspace
// from pausing.
func TestTunnelIsNotActivity(t *testing.T) {
	board := newFakeBoard(t)
	ensureTunnel(t, newTestTunnel(), "lease-1")
	kept := board.keptTunnel()
	a := newTestAgent(t)
	a.procDir, a.ptsDir = t.TempDir(), t.TempDir()
	for _, pid := range []int{kept.pid, kept.child} {
		stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
		if err != nil {
			t.Fatal(err)
		}
		writeStat(t, a.procDir, pid, string(stat))
	}
	activity, err := a.Activity()
	if err != nil || activity != (ActivityResponse{}) {
		t.Errorf("activity = %+v, %v, want none", activity, err)
	}
}
