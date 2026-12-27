package catalog

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// The catalog routes require a token. Without --token or CAIB_TOKEN, catalog
// commands must find one the way other caib commands do, here in the kubeconfig.
// A token the server rejects is replaced with the kubeconfig token, as other caib
// commands do, and not sent again.
func TestListSendsKubeconfigToken(t *testing.T) {
	tests := []struct {
		name     string
		envToken string
		want     []string
	}{
		{name: "no token given", want: []string{"Bearer kube-token"}},
		{name: "rejected token", envToken: "stale-token", want: []string{"Bearer stale-token", "Bearer kube-token"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetListFlagVars()
			var (
				mu      sync.Mutex
				gotAuth []string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/catalog/images":
					mu.Lock()
					gotAuth = append(gotAuth, r.Header.Get("Authorization"))
					mu.Unlock()
					if r.Header.Get("Authorization") != "Bearer kube-token" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"items":[]}`))
				default: // includes /v1/auth/config: no OIDC on this server
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			kubeconfig := filepath.Join(t.TempDir(), "config")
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
			t.Setenv("CAIB_TOKEN", tt.envToken)
			cmd := newListCmd() // binding the flags resets serverURL and authToken
			serverURL = srv.URL
			t.Cleanup(func() { serverURL, authToken = "", "" })

			if err := runList(cmd, nil); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(gotAuth, tt.want) {
				t.Fatalf("Authorization headers = %v, want %v", gotAuth, tt.want)
			}
		})
	}
}
