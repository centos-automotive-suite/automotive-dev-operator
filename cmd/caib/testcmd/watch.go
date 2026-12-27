package testcmd

import (
	"context"
	"io"
	"sync"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/clilog"
	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/logstream"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// watch reports a run's progress until the run has finished. It follows the logs
// beside that, because a step can be silent for long.
func (h *Handler) watch(ctx context.Context, name string, followLogs bool) (*buildcontract.TestRun, error) {
	ctx, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	var logs sync.WaitGroup
	defer logs.Wait()
	defer cancel()

	var lastPhase string
	var outageStart time.Time
	for {
		run, err := h.getTestRun(ctx, name)
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err == nil:
			outageStart = time.Time{}
			if followLogs && run.TaskRunName != "" {
				followLogs = false
				logs.Go(func() { h.followLogs(ctx, name, finished) })
			}
			if run.Phase.Finished() {
				close(finished)
				logs.Wait()
				return run, nil
			}
			if phase := describePhase(run); phase != lastPhase {
				clilog.Infof("status: %s\n", phase)
				lastPhase = phase
			}
		case !caibcommon.IsTransientError(err):
			return nil, err
		case outageStart.IsZero():
			outageStart = time.Now()
			clilog.Warnf("cannot read test run %s, trying again: %v\n", name, err)
		case time.Since(outageStart) > h.giveUpAfter:
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(h.pollInterval):
		}
	}
}

// followLogs prints a run's logs until it has all of them. Once the run has
// finished, it reads them only once more, for what came after the last stream.
func (h *Handler) followLogs(ctx context.Context, name string, finished <-chan struct{}) {
	logs := &logstream.State{}
	logs.LineHandler = func(line string) {
		if line == buildcontract.LogStreamCompleted {
			logs.Completed = true
		}
	}
	var lastError string
	for {
		lastRead := isClosed(finished)
		if err := h.streamLogs(ctx, name, logs); err != nil && ctx.Err() == nil && err.Error() != lastError {
			clilog.Warnf("cannot read the logs of test run %s: %v\n", name, err)
			lastError = err.Error()
		}
		if logs.Completed || lastRead {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-finished:
		case <-time.After(h.pollInterval):
		}
	}
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// awaitRelease waits for the board of a finished run to be released, and returns
// the run as it is then. The verdict stands whatever comes of the release, so a
// failed poll only means another one.
func (h *Handler) awaitRelease(ctx context.Context, run *buildcontract.TestRun) *buildcontract.TestRun {
	releasing := func() bool { return run.Lease != nil && run.Lease.State == api.TestRunLeaseReleasing }
	if !releasing() {
		return run
	}
	clilog.Infof("status: %s, releasing the board\n", run.Phase)
	ctx, cancel := context.WithTimeout(ctx, h.releaseWait)
	defer cancel()
	for releasing() {
		select {
		case <-ctx.Done():
			return run
		case <-time.After(h.pollInterval):
		}
		if latest, err := h.getTestRun(ctx, run.Name); err == nil {
			run = latest
		}
	}
	return run
}

func (h *Handler) getTestRun(ctx context.Context, name string) (*buildcontract.TestRun, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var run *buildcontract.TestRun
	err := h.api(func(client *buildapiclient.Client) (err error) {
		run, err = client.GetTestRun(ctx, name)
		return err
	})
	return run, err
}

// streamLogs prints a run's logs from where the last stream ended. It reads them
// outside api, which other requests need in the meantime.
func (h *Handler) streamLogs(ctx context.Context, name string, state *logstream.State) error {
	var body io.ReadCloser
	err := h.api(func(client *buildapiclient.Client) (err error) {
		body, err = client.TestRunLogs(ctx, name, state.StartTime)
		return err
	})
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	return logstream.StreamLogs(logstream.LogWriter(), body, state)
}
