//go:build linux

package buildapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"sigs.k8s.io/controller-runtime/pkg/client"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/workspaceagent"
)

// recordingAgent stands in for a workspace agent. It keeps what it is asked to
// run, as a run or in a terminal, and runs nothing: what the commands do is
// the agent's to test.
type recordingAgent struct {
	mu     sync.Mutex
	runs   []workspaceagent.CreateRequest
	shells []string
}

func (a *recordingAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.URL.Path {
	case "/runs":
		var req workspaceagent.CreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a.runs = append(a.runs, req)
		_ = json.NewEncoder(w).Encode(workspaceagent.Run{ID: req.ID, Command: req.Command, Status: "Running"})
	case "/shell":
		a.shells = append(a.shells, r.URL.Query().Get("command"))
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "6"))
		_, _, _ = conn.ReadMessage()
	default:
		http.NotFound(w, r)
	}
}

// wantCommands fails the test unless the agent was asked for exactly these
// runs and shells.
func (a *recordingAgent) wantCommands(t *testing.T, runs, shells []string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var got []string
	for _, run := range a.runs {
		got = append(got, run.Command)
	}
	if !reflect.DeepEqual(got, runs) {
		t.Errorf("runs = %q, want %q", got, runs)
	}
	if !reflect.DeepEqual(a.shells, shells) {
		t.Errorf("shells = %q, want %q", a.shells, shells)
	}
}

// boardTestClient returns a client for a workspace with leaseID, and the agent
// behind it.
func boardTestClient(t *testing.T, leaseID string) (*buildapiclient.Client, *recordingAgent) {
	t.Helper()
	agent := &recordingAgent{}
	server := httptest.NewServer(agent)
	t.Cleanup(server.Close)
	a, router := runTestServer(t, server.URL, "alice", false)
	kube, err := a.deps.getClientFromRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ws automotivev1alpha1.Workspace
	if err := kube.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "dev"}, &ws); err != nil {
		t.Fatal(err)
	}
	ws.Spec.LeaseID = leaseID
	if err := kube.Update(context.Background(), &ws); err != nil {
		t.Fatal(err)
	}
	return newRunClient(t, router), agent
}

func wantBadRequest(t *testing.T, err error, message string) {
	t.Helper()
	var response buildapiclient.HTTPError
	if !errors.As(err, &response) || response.HTTPStatusCode() != http.StatusBadRequest || !strings.Contains(err.Error(), message) {
		t.Fatalf("err = %v, want a 400 saying %q", err, message)
	}
}

// A workspace deploys one run at a time: the agent refuses a second one with
// the same exclusive key.
func TestWorkspaceDeployAsksTheAgentToCopyTheArtifacts(t *testing.T) {
	api, agent := boardTestClient(t, "lease-1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	run, err := api.DeployWorkspace(ctx, "dev", buildcontract.WorkspaceDeployRequest{ID: "deploy-1", Artifacts: []buildcontract.ArtifactMapping{
		{Src: "/workspace/src/my app", Dest: "/usr/local/bin/$(x)"}, {Src: "/b", Dest: "/it's"},
	}})
	if err != nil || run.ID != "deploy-1" {
		t.Fatalf("deploy: %+v, %v", run, err)
	}
	agent.wantCommands(t, []string{
		"'/ado/workspace-agent' 'board' 'deploy' '--lease' 'lease-1' '--' '/workspace/src/my app' '/usr/local/bin/$(x)' '/b' '/it'\\''s'",
	}, nil)
	if agent.runs[0].Options.Exclusive != "deploy" {
		t.Errorf("options = %+v, want one deploy at a time", agent.runs[0].Options)
	}
}

func TestWorkspaceDeployRefusesBadRequests(t *testing.T) {
	artifacts := []buildcontract.ArtifactMapping{{Src: "/a", Dest: "/a"}}
	for name, test := range map[string]struct {
		lease string
		req   buildcontract.WorkspaceDeployRequest
		want  string
	}{
		"no lease":     {"", buildcontract.WorkspaceDeployRequest{Artifacts: artifacts}, "no Jumpstarter lease associated with this workspace"},
		"no artifacts": {"lease-1", buildcontract.WorkspaceDeployRequest{}, "at least one artifact"},
		"invalid ID":   {"lease-1", buildcontract.WorkspaceDeployRequest{ID: "../x", Artifacts: artifacts}, "invalid run ID"},
		"too long": {"lease-1", buildcontract.WorkspaceDeployRequest{Artifacts: []buildcontract.ArtifactMapping{
			{Src: strings.Repeat("x", buildcontract.MaxWorkspaceRunCommandBytes), Dest: "/a"},
		}}, "too many artifacts"},
	} {
		t.Run(name, func(t *testing.T) {
			api, agent := boardTestClient(t, test.lease)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			_, err := api.DeployWorkspace(ctx, "dev", test.req)
			wantBadRequest(t, err, test.want)
			agent.wantCommands(t, nil, nil)
		})
	}
}
