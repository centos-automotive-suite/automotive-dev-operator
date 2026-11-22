package buildapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/workspaceagent"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// shellQuote returns s wrapped in POSIX single quotes with embedded single
// quotes escaped, safe for interpolation into a /bin/sh -c script.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// registerWorkspaceRoutes registers the workspace API routes on the v1 group.
func (a *APIServer) registerWorkspaceRoutes(v1 *gin.RouterGroup) {
	workspaceGroup := v1.Group("/workspaces")
	workspaceGroup.Use(a.authMiddleware())
	{
		workspaceGroup.POST("", a.wrapHandler("create workspace", a.createWorkspace))
		workspaceGroup.GET("", a.wrapHandler("list workspaces", a.listWorkspaces))
		workspaceGroup.GET("/:name", a.wrapNamedHandler("get workspace", a.getWorkspace))
		workspaceGroup.DELETE("/:name", a.wrapNamedHandler("delete workspace", a.deleteWorkspace))
		workspaceGroup.POST("/:name/start", a.wrapNamedHandler("start workspace", a.startWorkspace))
		workspaceGroup.POST("/:name/stop", a.wrapNamedHandler("stop workspace", a.stopWorkspace))
		workspaceGroup.POST("/:name/sync", a.wrapNamedHandler("sync workspace", a.syncWorkspace))
		workspaceGroup.POST("/:name/sync/plan", a.wrapNamedHandler("sync plan workspace", a.syncPlanWorkspace))
		workspaceGroup.GET("/:name/runs", a.wrapNamedHandler("list workspace runs", a.listWorkspaceRuns))
		workspaceGroup.DELETE("/:name/runs/:run", a.wrapNamedHandler("delete workspace run", a.deleteWorkspaceRun))
		workspaceGroup.POST("/:name/runs", a.wrapNamedHandler("create workspace run", a.createWorkspaceRun))
		workspaceGroup.GET("/:name/runs/:run", a.wrapNamedHandler("get workspace run", a.getWorkspaceRun))
		workspaceGroup.GET("/:name/runs/:run/logs", a.wrapNamedHandler("workspace run logs", a.workspaceRunLogs))
		workspaceGroup.POST("/:name/runs/:run/cancel", a.wrapNamedHandler("cancel workspace run", a.cancelWorkspaceRun))
		workspaceGroup.GET("/:name/shell", a.wrapNamedHandler("shell workspace", a.shellWorkspace))
		workspaceGroup.POST("/:name/deploy", a.wrapNamedHandler("deploy workspace", a.deployWorkspace))
		workspaceGroup.POST("/:name/board", a.wrapNamedHandler("board command workspace", a.boardCommandWorkspace))
		workspaceGroup.GET("/:name/board", a.wrapNamedHandler("board shell workspace", a.boardShellWorkspace))
		workspaceGroup.PUT("/:name/lease", a.handleSetWorkspaceLease)
	}
}

func (a *APIServer) startWorkspace(c *gin.Context, name string) {
	a.setWorkspaceStopped(c, name, false)
}

func (a *APIServer) stopWorkspace(c *gin.Context, name string) {
	a.setWorkspaceStopped(c, name, true)
}

func (a *APIServer) createWorkspace(c *gin.Context) {
	var req buildcontract.WorkspaceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request: " + err.Error()})
		return
	}

	if strings.TrimSpace(req.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}

	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	namespace := resolveNamespace()
	requester := a.resolveRequester(c)

	// Load workspace configuration from OperatorConfig
	operatorConfig, cfgErr := a.deps.loadOperatorConfig(c.Request.Context(), k8sClient, namespace)
	if cfgErr != nil && !k8serrors.IsNotFound(cfgErr) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load operator config"})
		return
	}
	var wsConfig *automotivev1alpha1.WorkspacesConfig
	if operatorConfig != nil {
		wsConfig = operatorConfig.Spec.Workspaces
	}

	arch := req.Arch
	if arch == "" {
		arch = wsConfig.GetDefaultArchitecture()
	}
	image := req.Image
	if image == "" {
		image = wsConfig.GetToolchainImage()
	}
	if !wsConfig.IsImageAllowed(image) {
		c.JSON(http.StatusForbidden, gin.H{"error": fmt.Sprintf("image %q is not in the allowed images list", image)})
		return
	}
	if status, verifyErr := verifyWorkspaceImage(c.Request.Context(), k8sClient, namespace, wsConfig, image, wsConfig.GetImagePullSecrets()); verifyErr != nil {
		c.JSON(status, gin.H{"error": verifyErr.Error()})
		return
	}
	pvcSize := wsConfig.GetPVCSize()

	// Resolve lease from ImageBuild if --from-build was used
	leaseID := req.Lease
	if leaseID == "" && req.FromBuild != "" {
		leaseID, err = a.resolveLeaseFromBuild(c.Request.Context(), k8sClient, namespace, req.FromBuild, requester)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("failed to resolve lease from build %q: %v", req.FromBuild, err)})
			return
		}
	}

	var clientConfig []byte
	if req.ClientConfig != "" {
		decoded, decErr := base64.StdEncoding.DecodeString(req.ClientConfig)
		if decErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "clientConfig must be base64 encoded"})
			return
		}
		clientConfig = decoded
	}

	// Check if workspace CR already exists
	existing := &automotivev1alpha1.Workspace{}
	err = k8sClient.Get(c.Request.Context(), client.ObjectKey{Namespace: namespace, Name: req.Name}, existing)
	if err == nil {
		if existing.DeletionTimestamp != nil {
			c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("workspace %q is still terminating, try again shortly", req.Name)})
		} else {
			c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("workspace %q already exists", req.Name)})
		}
		return
	}
	if !k8serrors.IsNotFound(err) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check existing workspace"})
		return
	}

	// Validate tmpfs: only allowed if enabled in OperatorConfig
	if req.TmpfsBuildDir && !wsConfig.GetTmpfsBuildDir() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "--tmpfs requires workspaces.tmpfsBuildDir to be enabled in OperatorConfig"})
		return
	}

	// Build resource requirements: user-requested → OperatorConfig default → controller default
	resources, err := buildWorkspaceResources(req.CPU, req.Memory, wsConfig)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var jmpClientSecret string
	if clientConfig != nil {
		jmpClientSecret = req.Name + "-jumpstarter-client"
	}

	// Create Workspace CR — the controller will create Pod, PVC, etc.
	ws := &automotivev1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{
			Name:      req.Name,
			Namespace: namespace,
		},
		Spec: automotivev1alpha1.WorkspaceSpec{
			Architecture:            arch,
			Image:                   image,
			LeaseID:                 leaseID,
			Owner:                   requester,
			ClientConfigSecretRef:   jmpClientSecret,
			PVCSize:                 pvcSize,
			Resources:               resources,
			StorageClass:            wsConfig.GetStorageClass(),
			NodeSelector:            wsConfig.GetNodeSelector(),
			TmpfsBuildDir:           req.TmpfsBuildDir,
			AutoPauseTimeoutMinutes: req.AutoPauseTimeoutMinutes,
		},
	}
	if err := k8sClient.Create(c.Request.Context(), ws); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to create workspace: %v", err)})
		return
	}

	// The Secret comes after the Workspace and is owned by it, so garbage
	// collection removes it whatever happens to this request. The controller
	// creates the pod only once the Workspace controls the Secret, so it never
	// mounts an existing one of the same name.
	if jmpClientSecret != "" {
		if code, err := createWorkspaceClientSecret(c.Request.Context(), k8sClient, ws, clientConfig); err != nil {
			// The request may be what failed, so use a context of our own. The
			// UID precondition spares a Workspace that took the name meanwhile.
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 30*time.Second)
			defer cancel()
			if delErr := k8sClient.Delete(cleanupCtx, ws, client.Preconditions{UID: &ws.UID}); delErr != nil && !k8serrors.IsNotFound(delErr) {
				a.log.Error(delErr, "failed to delete workspace after its client config secret failed", "workspace", ws.Name)
			}
			c.JSON(code, gin.H{"error": err.Error()})
			return
		}
	}

	c.JSON(http.StatusCreated, workspaceResponseFromCR(ws))
}

func (a *APIServer) listWorkspaces(c *gin.Context) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	namespace := resolveNamespace()
	requester := a.resolveRequester(c)
	limit, offset := parsePagination(c)

	wsList := &automotivev1alpha1.WorkspaceList{}
	if err := k8sClient.List(c.Request.Context(), wsList, &client.ListOptions{Namespace: namespace}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list workspaces"})
		return
	}

	// Sort by creation time (newest first) for stable pagination
	sort.Slice(wsList.Items, func(i, j int) bool {
		return wsList.Items[j].CreationTimestamp.Before(&wsList.Items[i].CreationTimestamp)
	})

	// Filter to owner's workspaces, then paginate
	owned := make([]buildcontract.WorkspaceResponse, 0, len(wsList.Items))
	for i := range wsList.Items {
		ws := &wsList.Items[i]
		if ws.Spec.Owner != requester {
			continue
		}
		owned = append(owned, workspaceResponseFromCR(ws))
	}

	c.JSON(http.StatusOK, applyPagination(owned, limit, offset))
}

func (a *APIServer) getWorkspace(c *gin.Context, name string) {
	ws, err := a.getOwnedWorkspace(c, name)
	if err != nil {
		return // response already sent
	}
	c.JSON(http.StatusOK, workspaceResponseFromCR(ws))
}

func (a *APIServer) deleteWorkspace(c *gin.Context, name string) {
	ws, err := a.getOwnedWorkspace(c, name)
	if err != nil {
		return // response already sent
	}

	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	// Garbage collection removes the client config Secret the Workspace owns.
	// Deleting by name could remove another user's Secret of the same name.
	if err := k8sClient.Delete(c.Request.Context(), ws); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to delete workspace: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("workspace %q deleted", name)})
}

func (a *APIServer) setWorkspaceStopped(c *gin.Context, name string, stopped bool) {
	ws, err := a.getOwnedWorkspace(c, name)
	if err != nil {
		return
	}

	if ws.Spec.Stopped == stopped {
		c.JSON(http.StatusOK, workspaceResponseFromCR(ws))
		return
	}

	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	patch := client.MergeFrom(ws.DeepCopy())
	ws.Spec.Stopped = stopped
	if err := k8sClient.Patch(c.Request.Context(), ws, patch); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to update workspace: %v", err)})
		return
	}

	c.JSON(http.StatusOK, workspaceResponseFromCR(ws))
}

func (a *APIServer) handleSetWorkspaceLease(c *gin.Context) {
	name := c.Param("name")
	var req struct {
		LeaseID string `json:"leaseID"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request: " + err.Error()})
		return
	}

	ws, err := a.getOwnedWorkspace(c, name)
	if err != nil {
		return
	}

	if ws.Spec.LeaseID == req.LeaseID {
		c.JSON(http.StatusOK, workspaceResponseFromCR(ws))
		return
	}

	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}

	patch := client.MergeFrom(ws.DeepCopy())
	ws.Spec.LeaseID = req.LeaseID
	if err := k8sClient.Patch(c.Request.Context(), ws, patch); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to update workspace lease: %v", err)})
		return
	}

	c.JSON(http.StatusOK, workspaceResponseFromCR(ws))
}

func (a *APIServer) getOwnedWorkspace(c *gin.Context, name string) (*automotivev1alpha1.Workspace, error) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return nil, fmt.Errorf("failed to create kubernetes client")
	}

	namespace := resolveNamespace()
	requester := a.resolveRequester(c)

	ws := &automotivev1alpha1.Workspace{}
	if err := k8sClient.Get(c.Request.Context(), client.ObjectKey{Namespace: namespace, Name: name}, ws); err != nil {
		if k8serrors.IsNotFound(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("workspace %q not found", name)})
			return nil, err
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get workspace"})
		return nil, err
	}

	if ws.Spec.Owner != requester {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("workspace %q not found", name)})
		return nil, fmt.Errorf("workspace %q not owned by %q", name, requester)
	}

	return ws, nil
}

// touchWorkspaceActivity updates LastActivityTime on the workspace status.
// Called from handlers that represent actual workspace usage (exec, shell, sync, deploy, board)
// so the auto-pause controller knows the workspace is in use.
func (a *APIServer) touchWorkspaceActivity(c *gin.Context, ws *automotivev1alpha1.Workspace) {
	if ws.Spec.Stopped {
		return
	}
	_ = a.patchWorkspaceActivity(c, ws)
}

// patchWorkspaceActivity sets LastActivityTime on the workspace status to now.
func (a *APIServer) patchWorkspaceActivity(c *gin.Context, ws *automotivev1alpha1.Workspace, opts ...client.MergeFromOption) error {
	k8sClient, err := a.deps.getClientFromRequest(c)
	if err != nil {
		return err
	}
	patch := client.MergeFromWithOptions(ws.DeepCopy(), opts...)
	now := metav1.Now()
	ws.Status.LastActivityTime = &now
	return k8sClient.Status().Patch(c.Request.Context(), ws, patch)
}

// syncWorkspace relays a sync upload, its request and then a tar stream, to
// the workspace's agent, which applies it.
func (a *APIServer) syncWorkspace(c *gin.Context, name string) {
	a.relaySync(c.Request.Context(), c, name, (*workspaceagent.Client).SyncUpload)
}

// syncPlanTimeout bounds a sync plan. The agent looks up every listed file
// and, for --delete, lists the whole workspace, so it gets far longer than
// other agent calls.
const syncPlanTimeout = 10 * time.Minute

func (a *APIServer) syncPlanWorkspace(c *gin.Context, name string) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), syncPlanTimeout)
	defer cancel()
	a.relaySync(ctx, c, name, (*workspaceagent.Client).PlanSync)
}

// relaySync passes the client's request body to the workspace's agent, and
// the agent's response back, without decoding either: the agent validates
// each request and enforces its size limit, and decoding or spooling a
// manifest or upload here would cost the build API memory or disk in
// proportion to it.
func (a *APIServer) relaySync(
	ctx context.Context, c *gin.Context, name string,
	call func(*workspaceagent.Client, context.Context, io.Reader) (*http.Response, error),
) {
	ws, agent, ok := a.runningWorkspaceAgent(c, name)
	if !ok {
		return
	}
	a.touchWorkspaceActivity(c, ws)
	resp, err := call(agent, ctx, c.Request.Body)
	if a.workspaceAgentError(c, err) {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	c.DataFromReader(http.StatusOK, resp.ContentLength, "application/json; charset=utf-8", resp.Body, nil)
}

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(_ *http.Request) bool { return true },
}

// shellWorkspace relays the client's websocket to a shell in the workspace
// agent.
func (a *APIServer) shellWorkspace(c *gin.Context, name string) {
	ws, agent, ok := a.runningWorkspaceAgent(c, name)
	if !ok {
		return
	}
	a.relayShell(c, name, ws, agent, "")
}

// boardShellWorkspace relays the client's websocket to an SSH session with a
// terminal on the workspace's board. The tunnel to the board is a background
// job of the shell's script, so it is in the shell's process group, the
// terminal's foreground group, and is hung up whichever way the session ends:
// by the kernel when the shell exits, as for any terminal whose controlling
// process exits, or by the agent when the client goes away.
func (a *APIServer) boardShellWorkspace(c *gin.Context, name string) {
	ws, agent, ok := a.leasedWorkspaceAgent(c, name)
	if !ok {
		return
	}
	a.relayShell(c, name, ws, agent, boardScript(ws.Spec.LeaseID, "-t root@127.0.0.1"))
}

// relayShell relays the client's websocket to a shell in the workspace agent
// that runs command, or an interactive shell when command is empty.
func (a *APIServer) relayShell(c *gin.Context, name string, ws *automotivev1alpha1.Workspace, agent *workspaceagent.Client, command string) {
	a.touchWorkspaceActivity(c, ws)
	shell, err := agent.Shell(c.Request.Context(), command)
	if a.workspaceAgentError(c, err) {
		return
	}
	defer func() { _ = shell.Close() }()
	conn, err := wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		a.log.Error(err, "websocket upgrade failed", "workspace", name)
		return
	}
	defer func() { _ = conn.Close() }()
	conn.SetReadLimit(buildcontract.MaxWorkspaceShellMessageBytes)
	shell.SetReadLimit(buildcontract.MaxWorkspaceShellMessageBytes)
	done := make(chan struct{})
	defer close(done)
	interval := a.shellPingInterval
	if interval == 0 {
		interval = defaultShellPingInterval
	}
	pingClient(conn, interval, done)
	input := make(chan struct{})
	go func() {
		relayMessages(shell, conn)
		close(input)
		// The shell's close carries its exit code, so the relay to the client
		// goes on after the client's side ends: input can fail because the
		// shell just closed. The agent may not answer the close passed on to
		// it, though, and a client that stopped reading would hold the relay
		// in a write forever.
		select {
		case <-done:
		case <-time.After(shellCloseWait):
			_ = shell.Close()
			_ = conn.Close()
		}
	}()
	relayMessages(conn, shell)
	// Closing the connection with keystrokes from the client still unread
	// resets it, which can discard the close before the client reads it, so
	// wait for the client to answer the close.
	select {
	case <-input:
	case <-time.After(time.Second):
	}
}

// shellCloseWait is how long the relay to a client goes on after the client's
// side ends.
const shellCloseWait = 5 * time.Second

// defaultShellPingInterval keeps an idle shell's connection under the
// OpenShift router's idle timeout.
const defaultShellPingInterval = 30 * time.Second

// pingClient pings conn every interval until done, so proxies on the way to
// the client don't drop an idle connection. A client that misses two pongs is
// gone: its reads time out, which ends the relay. Call it before reading from
// conn.
func pingClient(conn *websocket.Conn, interval time.Duration, done <-chan struct{}) {
	wait := 2*interval + interval/2
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(wait)) })
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				// A ping stuck behind output to a slow client is retried on
				// the next tick.
				_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(interval))
			}
		}
	}()
}

// relayMessages copies messages from src to dst until src closes, then passes
// its close on. Messages dst no longer takes are dropped, and src is still
// read, so that its close is answered.
func relayMessages(dst, src *websocket.Conn) {
	for {
		kind, data, err := src.ReadMessage()
		if err != nil {
			message := websocket.FormatCloseMessage(websocket.CloseGoingAway, "")
			var closed *websocket.CloseError
			// The codes for a missing status or a dropped connection are not
			// sent on the wire.
			if errors.As(err, &closed) && closed.Code != websocket.CloseNoStatusReceived && closed.Code != websocket.CloseAbnormalClosure {
				message = websocket.FormatCloseMessage(closed.Code, closed.Text)
			}
			_ = dst.WriteControl(websocket.CloseMessage, message, time.Now().Add(time.Second))
			return
		}
		_ = dst.WriteMessage(kind, data)
	}
}

func (a *APIServer) deployWorkspace(c *gin.Context, name string) {
	var req buildcontract.WorkspaceDeployRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRunRequestBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request: " + err.Error()})
		return
	}
	if len(req.Artifacts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "at least one artifact mapping is required"})
		return
	}
	for i, a := range req.Artifacts {
		if strings.TrimSpace(a.Src) == "" || strings.TrimSpace(a.Dest) == "" || strings.ContainsRune(a.Src+a.Dest, 0) {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("artifact[%d]: src and dest are required and must not contain NUL", i)})
			return
		}
	}
	if req.ID == "" {
		req.ID = uuid.NewString()
	}
	if !workspaceagent.ValidID(req.ID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid run ID"})
		return
	}
	ws, agent, ok := a.leasedWorkspaceAgent(c, name)
	if !ok {
		return
	}
	command := deployScript(ws.Spec.LeaseID, req.Artifacts)
	if len(command) > buildcontract.MaxWorkspaceRunCommandBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many artifacts to deploy at once"})
		return
	}
	// One deploy at a time: overlapping deploys to the board could write the
	// same files at once.
	a.startWorkspaceRun(c, name, ws, agent, workspaceagent.CreateRequest{ID: req.ID, Command: command, Options: workspaceagent.Options{Exclusive: "deploy"}}, 0)
}

// boardCommandWorkspace runs a command on the workspace's board as a workspace
// run. Board commands may run alongside each other and a deploy: each run
// opens a tunnel of its own.
func (a *APIServer) boardCommandWorkspace(c *gin.Context, name string) {
	var req buildcontract.WorkspaceBoardRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRunRequestBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON request"})
		return
	}
	if strings.TrimSpace(req.Command) == "" || strings.ContainsRune(req.Command, 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command is required and must not contain NUL"})
		return
	}
	if req.ID == "" {
		req.ID = uuid.NewString()
	}
	if !workspaceagent.ValidID(req.ID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid run ID"})
		return
	}
	ws, agent, ok := a.leasedWorkspaceAgent(c, name)
	if !ok {
		return
	}
	// The board's shell runs the command, so ssh gets it as one argument.
	command := boardScript(ws.Spec.LeaseID, "root@127.0.0.1 "+shellQuote(req.Command))
	if len(command) > buildcontract.MaxWorkspaceRunCommandBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command is too long to run on the board"})
		return
	}
	a.startWorkspaceRun(c, name, ws, agent, workspaceagent.CreateRequest{ID: req.ID, Command: command}, 0)
}

// leasedWorkspaceAgent is runningWorkspaceAgent for a workspace with a
// Jumpstarter lease, through which the workspace reaches its board.
func (a *APIServer) leasedWorkspaceAgent(c *gin.Context, name string) (*automotivev1alpha1.Workspace, *workspaceagent.Client, bool) {
	ws, agent, ok := a.runningWorkspaceAgent(c, name)
	if !ok {
		return nil, nil, false
	}
	if ws.Spec.LeaseID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no Jumpstarter lease associated with this workspace"})
		return nil, nil, false
	}
	return ws, agent, true
}

// boardSSHWaitSeconds bounds how long reaching the board waits for the tunnel
// and SSH.
var boardSSHWaitSeconds = 60

// boardTunnelScript starts a script that reaches the board over SSH, as
// $SSH_CMD $SSH_KEY root@127.0.0.1. The board is behind the Jumpstarter lab
// network and not routable from the workspace pod, so the script first
// forwards a port to it through the lease: one the OS picks, which the tunnel
// prints as host:port, or [host]:port for IPv6. The tunnel is a background
// job of the script, so it stays in the script's process group: the agent
// stops a run's whole process group when the script exits, so cancelling or
// timing out a run stops the tunnel too.
func boardTunnelScript(leaseID string) string {
	var script strings.Builder
	script.WriteString(`set -e
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o ControlMaster=auto -o ControlPath=/tmp/.ssh-mux-%r@%h:%p -o ControlPersist=60"
SSH_KEY="-i /workspace/.ssh/id_ed25519"
TUNNEL_OUT=$(mktemp)
trap 'rm -f "$TUNNEL_OUT"' EXIT
`)
	script.WriteString("jmp shell --lease " + shellQuote(leaseID) + " -- j tcp forward-tcp --address 0.0.0.0 0 </dev/null >\"$TUNNEL_OUT\" 2>/dev/null &\n")
	script.WriteString(`TUNNEL_PID=$!
echo "Waiting for tunnel..."
`)
	fmt.Fprintf(&script, "DEADLINE=$(( $(date +%%s) + %d ))\n", boardSSHWaitSeconds)
	script.WriteString(`while PORT=$(sed -nE 's/^(\[[0-9a-fA-F:.]+\]|[0-9.]+):([0-9]+)$/\2/p' "$TUNNEL_OUT"); [ -z "$PORT" ]; do
  if ! kill -0 $TUNNEL_PID 2>/dev/null; then echo "Tunnel process died"; exit 1; fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then echo "Timed out waiting for the tunnel"; exit 1; fi
  sleep 1
done
SSH_CMD="ssh -p $PORT $SSH_OPTS"
SSH_READY=false
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if ! kill -0 $TUNNEL_PID 2>/dev/null; then echo "Tunnel process died"; exit 1; fi
  if $SSH_CMD $SSH_KEY root@127.0.0.1 true 2>/dev/null; then SSH_READY=true; break; fi
  if sshpass -p password $SSH_CMD root@127.0.0.1 'mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys' </workspace/.ssh/id_ed25519.pub 2>/dev/null; then
    echo "SSH key injected"; SSH_READY=true; break
  fi
  sleep 1
done
if [ "$SSH_READY" != "true" ]; then echo "Timed out waiting for SSH"; exit 1; fi
echo "Tunnel ready"
`)
	return script.String()
}

// deployScript copies artifacts to the board over SSH.
func deployScript(leaseID string, artifacts []buildcontract.ArtifactMapping) string {
	var script strings.Builder
	script.WriteString(boardTunnelScript(leaseID))
	// The shell traces each rsync as it runs it, with its arguments expanded.
	script.WriteString("set -x\n")
	for _, artifact := range artifacts {
		script.WriteString("rsync -avz --chmod=+x -e \"$SSH_CMD $SSH_KEY\" " + shellQuote(artifact.Src) + " root@127.0.0.1:" + shellQuote(artifact.Dest) + "\n")
	}
	script.WriteString("{ set +x; } 2>/dev/null\n")
	fmt.Fprintf(&script, "echo \"Deploy complete: %d artifact(s)\"\n", len(artifacts))
	script.WriteString("$SSH_CMD -O exit root@127.0.0.1 2>/dev/null || true\n")
	return script.String()
}

// boardScript runs ssh with args on the board, then exits with ssh's exit
// code: the remote command's, or 255 when ssh itself fails.
func boardScript(leaseID, args string) string {
	return boardTunnelScript(leaseID) + "STATUS=0\n$SSH_CMD $SSH_KEY " + args + " || STATUS=$?\n" +
		"$SSH_CMD -O exit root@127.0.0.1 2>/dev/null || true\nexit $STATUS\n"
}

// buildWorkspaceResources constructs resource requirements from user input and config.
// If the user specifies CPU/memory, those values are used for both requests and limits.
// Values are validated against maxResources from the OperatorConfig if set.
// Returns nil (use controller defaults) when no user input and no config defaults.
func buildWorkspaceResources(cpu, memory string, wsConfig *automotivev1alpha1.WorkspacesConfig) (*corev1.ResourceRequirements, error) {
	if cpu == "" && memory == "" {
		// No user override — use OperatorConfig defaults (or nil for controller defaults)
		if wsConfig != nil && wsConfig.Resources != nil {
			return wsConfig.Resources, nil
		}
		return nil, nil
	}

	// Start from OperatorConfig defaults, then overlay user values
	res := &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{},
		Limits:   corev1.ResourceList{},
	}
	if wsConfig != nil && wsConfig.Resources != nil {
		res = wsConfig.Resources.DeepCopy()
	}
	if res.Requests == nil {
		res.Requests = corev1.ResourceList{}
	}
	if res.Limits == nil {
		res.Limits = corev1.ResourceList{}
	}

	if cpu != "" {
		q, err := resource.ParseQuantity(cpu)
		if err != nil {
			return nil, fmt.Errorf("invalid --cpu value %q: %v", cpu, err)
		}
		if wsConfig != nil && wsConfig.MaxResources != nil {
			if maxCPU, ok := wsConfig.MaxResources.Limits[corev1.ResourceCPU]; ok && q.Cmp(maxCPU) > 0 {
				return nil, fmt.Errorf("requested CPU %s exceeds maximum %s", cpu, maxCPU.String())
			}
		}
		res.Requests[corev1.ResourceCPU] = q
		res.Limits[corev1.ResourceCPU] = q
	}

	if memory != "" {
		q, err := resource.ParseQuantity(memory)
		if err != nil {
			return nil, fmt.Errorf("invalid --memory value %q: %v", memory, err)
		}
		minMemory := resource.MustParse("6Mi")
		if q.Cmp(minMemory) < 0 {
			return nil, fmt.Errorf("invalid --memory value %q: must be at least %s", memory, minMemory.String())
		}
		if wsConfig != nil && wsConfig.MaxResources != nil {
			if maxMem, ok := wsConfig.MaxResources.Limits[corev1.ResourceMemory]; ok && q.Cmp(maxMem) > 0 {
				return nil, fmt.Errorf("requested memory %s exceeds maximum %s", memory, maxMem.String())
			}
		}
		res.Requests[corev1.ResourceMemory] = q
		res.Limits[corev1.ResourceMemory] = q
	}

	return res, nil
}

func workspaceResponseFromCR(ws *automotivev1alpha1.Workspace) buildcontract.WorkspaceResponse {
	phase := ws.Status.Phase
	reason := ws.Status.Reason
	message := ws.Status.Message
	if phase == "" {
		phase = "Pending"
	}
	// Reflect spec intent when status hasn't caught up yet
	if ws.Spec.Stopped && phase != "Stopped" {
		phase = "Stopping"
		reason, message = "", ""
	} else if !ws.Spec.Stopped && phase == "Stopped" {
		phase = "Starting"
		reason, message = "", ""
	}
	age := ""
	if !ws.CreationTimestamp.IsZero() {
		age = time.Since(ws.CreationTimestamp.Time).Truncate(time.Second).String()
	}
	var autoPauseTimeout string
	switch {
	case ws.Spec.AutoPauseTimeoutMinutes == nil:
		autoPauseTimeout = "default"
	case *ws.Spec.AutoPauseTimeoutMinutes == 0:
		autoPauseTimeout = "disabled"
	default:
		autoPauseTimeout = fmt.Sprintf("%dm", *ws.Spec.AutoPauseTimeoutMinutes)
	}

	lastActivity := ""
	if ws.Status.LastActivityTime != nil {
		elapsed := time.Since(ws.Status.LastActivityTime.Time)
		if elapsed < time.Minute {
			lastActivity = "just now"
		} else {
			lastActivity = elapsed.Truncate(time.Minute).String() + " ago"
		}
	}

	return buildcontract.WorkspaceResponse{
		Name:             ws.Name,
		Phase:            phase,
		Reason:           string(reason),
		Message:          message,
		Lease:            ws.Spec.LeaseID,
		Arch:             ws.Spec.Architecture,
		PodName:          ws.Status.PodName,
		Age:              age,
		AutoPauseTimeout: autoPauseTimeout,
		LastActivity:     lastActivity,
	}
}

// buildFlashInfo holds lease and client config extracted from an ImageBuild.
func (a *APIServer) resolveLeaseFromBuild(ctx context.Context, k8sClient client.Client, namespace, buildName, requester string) (string, error) {
	build := &automotivev1alpha1.ImageBuild{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: buildName}, build); err != nil {
		return "", fmt.Errorf("ImageBuild %q not found: %w", buildName, err)
	}
	if owner := build.Annotations[labels.RequestedBy]; owner != requester {
		return "", fmt.Errorf("ImageBuild %q is owned by a different user", buildName)
	}
	if build.Status.LeaseID == "" {
		return "", fmt.Errorf("ImageBuild %q has no lease ID (was --flash used?)", buildName)
	}
	return build.Status.LeaseID, nil
}

// flushWriter wraps an http.ResponseWriter and flushes after every Write,
// ensuring streamed data reaches the client (and intermediate proxies like
// HAProxy) immediately instead of sitting in Go's response buffer.
// A mutex serializes writes because the SPDY executor copies stdout and stderr
// in separate goroutines — concurrent writes corrupt HTTP chunked encoding.
type flushWriter struct {
	mu      sync.Mutex
	w       io.Writer
	flusher http.Flusher
}

func newFlushWriter(w http.ResponseWriter) *flushWriter {
	fw := &flushWriter{w: w}
	if f, ok := w.(http.Flusher); ok {
		fw.flusher = f
	}
	return fw
}

func (fw *flushWriter) Write(p []byte) (int, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	n, err := fw.w.Write(p)
	if fw.flusher != nil {
		fw.flusher.Flush()
	}
	return n, err
}

// createWorkspaceClientSecret stores the Jumpstarter client config for ws.
// It never reuses an existing Secret: a flashing build with the same name has
// one by this name, holding another user's config.
func createWorkspaceClientSecret(ctx context.Context, k8sClient client.Client, ws *automotivev1alpha1.Workspace, config []byte) (int, error) {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ws.Spec.ClientConfigSecretRef,
			Namespace: ws.Namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: automotivev1alpha1.GroupVersion.String(),
				Kind:       "Workspace",
				Name:       ws.Name,
				UID:        ws.UID,
				// The controller mounts the Secret only once the Workspace
				// controls it. No blockOwnerDeletion: that would need update
				// on workspaces/finalizers.
				Controller: new(true),
			}},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"client.yaml": config},
	}
	if err := k8sClient.Create(ctx, secret); err != nil {
		if k8serrors.IsAlreadyExists(err) {
			return http.StatusConflict, fmt.Errorf("secret %s already exists, choose another workspace name", secret.Name)
		}
		return http.StatusInternalServerError, fmt.Errorf("failed to create client config secret: %w", err)
	}
	return 0, nil
}
