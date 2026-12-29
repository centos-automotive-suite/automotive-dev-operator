//go:build linux

package buildapi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func TestWorkspaceBoardCommandAsksTheAgentToRunItOnTheBoard(t *testing.T) {
	api, agent := boardTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	run, err := api.BoardCommandWorkspace(ctx, "dev", buildcontract.WorkspaceBoardRequest{ID: "board-1", Command: `printf '%s' "$(x)"; exit 7`})
	if err != nil || run.ID != "board-1" {
		t.Fatalf("board command: %+v, %v", run, err)
	}
	agent.wantCommands(t, []string{
		`'/ado/workspace-agent' 'board' 'command' '--lease' 'lease-1' '--' 'printf '\''%s'\'' "$(x)"; exit 7'`,
	}, nil)
	// Board commands may run alongside each other and a deploy.
	if agent.runs[0].Options.Exclusive != "" {
		t.Errorf("options = %+v, want no exclusive key", agent.runs[0].Options)
	}
}

// The board command must be valid and fit the run command limit once quoted
// for the agent, and the workspace must have a lease; otherwise nothing
// starts.
func TestWorkspaceBoardCommandRefusesBadRequests(t *testing.T) {
	for name, test := range map[string]struct {
		lease string
		req   buildcontract.WorkspaceBoardRequest
		want  string
	}{
		"no lease":        {"", buildcontract.WorkspaceBoardRequest{Command: "true"}, "no Jumpstarter lease associated with this workspace"},
		"empty command":   {"lease-1", buildcontract.WorkspaceBoardRequest{Command: " "}, "command is required"},
		"NUL":             {"lease-1", buildcontract.WorkspaceBoardRequest{Command: "a\x00b"}, "NUL"},
		"invalid ID":      {"lease-1", buildcontract.WorkspaceBoardRequest{ID: "../x", Command: "true"}, "invalid run ID"},
		"too long quoted": {"lease-1", buildcontract.WorkspaceBoardRequest{Command: strings.Repeat("x", buildcontract.MaxWorkspaceRunCommandBytes-10)}, "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			api, agent := boardTestClient(t, test.lease)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := api.BoardCommandWorkspace(ctx, "dev", test.req)
			wantBadRequest(t, err, test.want)
			agent.wantCommands(t, nil, nil)
		})
	}
}

func TestWorkspaceBoardShellRelaysASessionOnTheBoard(t *testing.T) {
	api, agent := boardTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := api.BoardShellWorkspace(ctx, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _, err = conn.ReadMessage()
	if closed, ok := errors.AsType[*websocket.CloseError](err); !ok || closed.Code != websocket.CloseNormalClosure || closed.Text != "6" {
		t.Errorf("session ended with %v, want a normal close with exit code 6", err)
	}
	agent.wantCommands(t, nil, []string{"'/ado/workspace-agent' 'board' 'shell' '--lease' 'lease-1' '--'"})
}

func TestWorkspaceBoardShellWithoutALeaseStartsNothing(t *testing.T) {
	api, agent := boardTestClient(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := api.BoardShellWorkspace(ctx, "dev")
	wantBadRequest(t, err, "no Jumpstarter lease associated with this workspace")
	agent.wantCommands(t, nil, nil)
}
