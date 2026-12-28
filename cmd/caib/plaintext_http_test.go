package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	caibcommon "github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/common"
)

func TestAllowInsecureHTTPFlagDefaultsFromEnv(t *testing.T) {
	for env, want := range map[string]string{"": "false", "true": "true", "1": "true", "bogus": "false"} {
		t.Setenv(caibcommon.AllowInsecureHTTPEnv, env)
		flag := newRootCmd().PersistentFlags().Lookup("allow-insecure-http")
		if flag == nil || flag.DefValue != want {
			t.Fatalf("env %q: flag = %+v, want default %s", env, flag, want)
		}
	}
}

// TestCatalogPlaintextGuardWiring runs a catalog command through the root
// command to check that --allow-insecure-http and its env var reach the guard,
// and that an explicit --allow-insecure-http=false beats the env var.
func TestCatalogPlaintextGuardWiring(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("CAIB_TOKEN", "")
	kubeconfig := filepath.Join(home, "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
current-context: test
contexts:
- name: test
  context: {cluster: test, user: test}
clusters:
- name: test
  cluster: {server: "https://cluster.invalid"}
users:
- name: test
  user: {token: kube-token}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Cleanup(func() { caibcommon.SetAllowInsecureHTTP(false) })

	tests := []struct {
		name        string
		env         string
		extraArgs   []string
		wantBlocked bool
	}{
		{name: "no opt-in", wantBlocked: true},
		{name: "flag opt-in", extraArgs: []string{"--allow-insecure-http"}},
		{name: "env opt-in", env: "true"},
		{name: "flag false beats env", env: "true", extraArgs: []string{"--allow-insecure-http=false"}, wantBlocked: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(caibcommon.AllowInsecureHTTPEnv, tt.env)
			root := newRootCmd()
			root.SetArgs(append([]string{"catalog", "list", "--server", "http://build-api.invalid"}, tt.extraArgs...))
			err := root.Execute()
			if err == nil {
				t.Fatal("expected an error: nothing listens at build-api.invalid")
			}
			if blocked := errors.Is(err, caibcommon.ErrPlaintextAutoToken); blocked != tt.wantBlocked {
				t.Fatalf("blocked = %v, want %v (err: %v)", blocked, tt.wantBlocked, err)
			}
		})
	}
}
