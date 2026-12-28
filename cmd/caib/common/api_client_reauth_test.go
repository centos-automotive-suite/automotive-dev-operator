package caibcommon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/auth"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
)

// TestExecuteWithReauthSendsEachTokenOnce covers recovery from a 401: the OIDC
// session is asked for a token first, the kubeconfig after, and no token the
// server has already rejected is sent again.
func TestExecuteWithReauthSendsEachTokenOnce(t *testing.T) {
	tests := []struct {
		name     string
		initial  string // token held before the call; "" resolves the cached session
		oidcDown bool   // the server cannot serve its OIDC config, so re-authentication fails
		accepted []string
		want     []string // tokens sent, in order; "cached" stands for the cached session token
		wantErr  []string // substrings the returned error must contain; nil for success
	}{
		{
			name:     "rejected cached token, kubeconfig token accepted",
			accepted: []string{"kube-token"},
			want:     []string{"cached", "kube-token"},
		},
		{
			name:    "rejected cached token, kubeconfig token rejected",
			want:    []string{"cached", "kube-token"},
			wantErr: []string{"401"},
		},
		{
			name:     "session token is tried before the kubeconfig",
			initial:  "stale-token",
			accepted: []string{"cached", "kube-token"},
			want:     []string{"stale-token", "cached"},
		},
		{
			name:     "re-authentication fails, kubeconfig token accepted",
			initial:  "stale-token",
			oidcDown: true,
			accepted: []string{"kube-token"},
			want:     []string{"stale-token", "kube-token"},
		},
		{
			name:     "re-authentication fails, kubeconfig token rejected",
			initial:  "stale-token",
			oidcDown: true,
			want:     []string{"stale-token", "kube-token"},
			wantErr:  []string{"401", "re-authentication failed"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			homeDir := isolateHome(t)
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

			// An issuer that cannot be reached for a browser login, so the only
			// session token is the cached one.
			issuerSrv := httptest.NewServer(http.NotFoundHandler())
			defer issuerSrv.Close()
			cachedToken := makeTestJWT(issuerSrv.URL, time.Hour)
			writeTokenCache(t, homeDir, auth.TokenCache{
				Token:     cachedToken,
				ExpiresAt: time.Now().Add(time.Hour),
				Issuer:    issuerSrv.URL,
			})
			named := func(token string) string {
				if token == "cached" {
					return cachedToken
				}
				return token
			}

			var (
				mu   sync.Mutex
				sent []string
			)
			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/auth/config" {
					if tt.oidcDown {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"clientId": "test-client",
						"jwt":      []map[string]any{{"issuer": map[string]any{"url": issuerSrv.URL}}},
					})
					return
				}
				token := r.Header.Get("Authorization")[len("Bearer "):]
				mu.Lock()
				sent = append(sent, token)
				mu.Unlock()
				if !slices.ContainsFunc(tt.accepted, func(a string) bool { return named(a) == token }) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`[]`))
			}))
			defer apiSrv.Close()

			token := tt.initial
			err := ExecuteWithReauth(apiSrv.URL, &token, false, func(client *buildapiclient.Client) error {
				_, listErr := client.ListBuilds(context.Background(), false)
				return listErr
			})
			if (err != nil) != (tt.wantErr != nil) {
				t.Fatalf("err = %v, want error containing %q", err, tt.wantErr)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}

			want := make([]string, len(tt.want))
			for i, w := range tt.want {
				want[i] = named(w)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sent, want) {
				t.Fatalf("tokens sent = %v, want %v", sent, want)
			}
		})
	}
}
