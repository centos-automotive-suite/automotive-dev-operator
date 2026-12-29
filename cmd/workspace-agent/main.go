// Command workspace-agent runs workspace commands for the build API. The
// workspace controller copies it into each workspace pod.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/workspaceagent"
)

const usage = `usage: workspace-agent start|serve|board [flags]

  start  run the agent as a daemon and return at once
  serve  run the agent in the foreground
  board  use the workspace's board, through the tunnel a running agent keeps`

type config struct {
	stateDir, workdir, exportDir, workspace, listen, filesListen, tokenFile, certFile, keyFile string
	maxUpload, maxFile                                                                         int64
	buildUploads                                                                               bool
}

func parseFlags(name string, args []string) (config, error) {
	var cfg config
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&cfg.stateDir, "state-dir", workspaceagent.StateDir, "directory for the agent's lock, log, run records and tunnel socket")
	flags.StringVar(&cfg.workdir, "workdir", "/workspace/src", "working directory for commands")
	flags.StringVar(&cfg.exportDir, "export-dir", "/workspace/export", "directory served to builds holding a file grant")
	flags.StringVar(&cfg.workspace, "workspace", "/workspace", "directory builds copy files from")
	flags.StringVar(&cfg.listen, "listen", fmt.Sprintf(":%d", workspaceagent.APIPort), "address of the agent API")
	flags.StringVar(&cfg.filesListen, "files-listen", fmt.Sprintf(":%d", workspaceagent.FilesPort), "address of the file server for builds")
	flags.StringVar(&cfg.tokenFile, "token-file", workspaceagent.TokenDir+"/"+workspaceagent.TokenKey, "file holding the API bearer token")
	flags.StringVar(&cfg.certFile, "tls-cert", workspaceagent.TLSDir+"/tls.crt", "serving certificate; plain HTTP when empty")
	flags.StringVar(&cfg.keyFile, "tls-key", workspaceagent.TLSDir+"/tls.key", "serving certificate key")
	flags.Int64Var(&cfg.maxUpload, "max-upload", workspaceagent.MaxSyncUploadBytes, "bytes a sync upload may unpack")
	flags.Int64Var(&cfg.maxFile, "max-file", workspaceagent.MaxSyncUploadBytes, "bytes each file in a sync upload may hold")
	flags.BoolVar(&cfg.buildUploads, "build-uploads", false, "take only the regular files with plain names that a build's upload pod takes")
	err := flags.Parse(args)
	return cfg, err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "start":
		err = start(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "board":
		os.Exit(workspaceagent.Board(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "workspace-agent:", err)
		os.Exit(1)
	}
}

// start re-executes the agent as "serve" in a new session, with its output in
// agent.log, and returns. The kubelet waits for a postStart command until
// nothing holds its output, so the daemon must not inherit it.
func start(args []string) error {
	cfg, err := parseFlags("start", args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(cfg.stateDir, "agent.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer func() { _ = devNull.Close() }()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	process, err := os.StartProcess(self, append([]string{self, "serve"}, args...), &os.ProcAttr{
		Dir:   "/",
		Files: []*os.File{devNull, logFile, logFile},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return err
	}
	return process.Release()
}

func serve(args []string) error {
	cfg, err := parseFlags("serve", args)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
		return err
	}
	// One agent per volume. Take the lock before recovering records: a second
	// agent would mark the first one's live runs Interrupted.
	lock, err := os.OpenFile(filepath.Join(cfg.stateDir, "agent.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("another agent holds %s", lock.Name())
		}
		return err
	}
	if err := workspaceagent.BecomeSubreaper(); err != nil {
		return fmt.Errorf("becoming a child subreaper: %w", err)
	}
	token, err := os.ReadFile(cfg.tokenFile)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(token)) == "" {
		return fmt.Errorf("token file %s is empty", cfg.tokenFile)
	}
	agent, err := workspaceagent.New(filepath.Join(cfg.stateDir, "runs"), cfg.workdir, cfg.workspace, log)
	if err != nil {
		return err
	}
	agent.LimitUploads(cfg.maxUpload, cfg.maxFile)
	if cfg.buildUploads {
		agent.TakeBuildUploads()
	}
	files, err := workspaceagent.NewFiles(cfg.exportDir, filepath.Join(cfg.stateDir, "file-grants.json"))
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              cfg.listen,
		Handler:           agent.Handler(strings.TrimSpace(string(token)), files),
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Plain HTTP: TLS would need the service CA in every build's DNF and
	// image builder. The per-build grant token guards access instead.
	fileServer := &http.Server{
		Addr:              cfg.filesListen,
		Handler:           files.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	tunnelSocket, err := workspaceagent.ListenTunnel(cfg.stateDir)
	if err != nil {
		return err
	}
	tunnelServer := &http.Server{
		Handler:           workspaceagent.NewTunnel(log).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errs := make(chan error, 3)
	go func() { errs <- fileServer.ListenAndServe() }()
	go func() { errs <- tunnelServer.Serve(tunnelSocket) }()
	go func() {
		if cfg.certFile == "" {
			errs <- server.ListenAndServe()
			return
		}
		certs, err := workspaceagent.NewCertificateReloader(cfg.certFile, cfg.keyFile)
		if err != nil {
			errs <- err
			return
		}
		server.TLSConfig = &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12}
		errs <- server.ListenAndServeTLS("", "")
	}()
	log.Info("Workspace agent listening", "api", cfg.listen, "files", cfg.filesListen, "protocol", workspaceagent.ProtocolVersion)
	return <-errs
}
