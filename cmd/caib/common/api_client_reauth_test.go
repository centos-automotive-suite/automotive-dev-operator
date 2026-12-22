package caibcommon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/auth"
	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
)

// writeKubeconfigToken points KUBECONFIG at a config whose only credential is token.
func writeKubeconfigToken(t *testing.T, token string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	config := `apiVersion: v1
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
  user: {token: ` + token + `}
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
}

// newOIDCTestAPI starts an API server that advertises an OIDC issuer and calls
// handleAPI for every non-discovery request.
func newOIDCTestAPI(t *testing.T, handleAPI http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	issuerSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(issuerSrv.Close)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"clientId": "test-client",
			"jwt": []map[string]any{{
				"issuer": map[string]any{"url": issuerSrv.URL},
			}},
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		handleAPI(w, r)
	})
	apiSrv := httptest.NewServer(mux)
	t.Cleanup(apiSrv.Close)
	return apiSrv, issuerSrv.URL
}

// authHeaderRecorder records API request credentials in arrival order.
type authHeaderRecorder struct {
	mu      sync.Mutex
	headers []string
}

func (r *authHeaderRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.headers = append(r.headers, req.Header.Get("Authorization"))
}

func (r *authHeaderRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headers...)
}

func TestExecuteWithReauthRejectedCachedTokenUsesKubeconfig(t *testing.T) {
	homeDir := isolateHome(t)
	writeKubeconfigToken(t, "kube-token")

	var recorder authHeaderRecorder
	apiSrv, issuerURL := newOIDCTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		switch r.Header.Get("Authorization") {
		case "Bearer kube-token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token rejected"}`))
		}
	})

	cachedToken := makeTestJWT(issuerURL, time.Hour)
	writeTokenCache(t, homeDir, auth.TokenCache{
		Token:     cachedToken,
		ExpiresAt: time.Now().Add(time.Hour),
		Issuer:    issuerURL,
	})

	token := ""
	err := ExecuteWithReauth(apiSrv.URL, &token, false, func(client *buildapiclient.Client) error {
		_, listErr := client.ListBuilds(context.Background(), false)
		return listErr
	})
	if err != nil {
		t.Fatalf("expected kubeconfig recovery to succeed, got %v", err)
	}

	got := recorder.snapshot()
	if len(got) != 2 {
		t.Fatalf("expected two API requests, got %d (%v)", len(got), got)
	}
	if got[0] != "Bearer "+cachedToken {
		t.Errorf("first request used %q, want the cached token", got[0])
	}
	if got[1] != "Bearer kube-token" {
		t.Errorf("second request used %q, want the kubeconfig token", got[1])
	}
	if token != "kube-token" {
		t.Errorf("token after recovery = %q, want kube-token", token)
	}
}

func TestExecuteWithReauthDoesNotRetryRejectedCachedToken(t *testing.T) {
	homeDir := isolateHome(t)
	writeKubeconfigToken(t, "also-rejected")

	var recorder authHeaderRecorder
	apiSrv, issuerURL := newOIDCTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token rejected"}`))
	})

	cachedToken := makeTestJWT(issuerURL, time.Hour)
	writeTokenCache(t, homeDir, auth.TokenCache{
		Token:     cachedToken,
		ExpiresAt: time.Now().Add(time.Hour),
		Issuer:    issuerURL,
	})

	token := ""
	err := ExecuteWithReauth(apiSrv.URL, &token, false, func(client *buildapiclient.Client) error {
		_, listErr := client.ListBuilds(context.Background(), false)
		return listErr
	})
	if err == nil {
		t.Fatal("expected recovery to fail")
	}

	got := recorder.snapshot()
	if len(got) != 2 {
		t.Fatalf("expected exactly two credential attempts, got %d (%v)", len(got), got)
	}
	if got[0] != "Bearer "+cachedToken || got[1] != "Bearer also-rejected" {
		t.Fatalf("credential attempts = %v, want cached token then kubeconfig token", got)
	}
	for i, header := range got[1:] {
		if header == "Bearer "+cachedToken {
			t.Fatalf("rejected cached token was retried at attempt %d", i+2)
		}
	}
}

func TestExecuteWithReauthWithoutAlternateCredentialStops(t *testing.T) {
	homeDir := isolateHome(t)

	var recorder authHeaderRecorder
	apiSrv, issuerURL := newOIDCTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token rejected"}`))
	})

	cachedToken := makeTestJWT(issuerURL, time.Hour)
	writeTokenCache(t, homeDir, auth.TokenCache{
		Token:     cachedToken,
		ExpiresAt: time.Now().Add(time.Hour),
		Issuer:    issuerURL,
	})

	token := ""
	err := ExecuteWithReauth(apiSrv.URL, &token, false, func(client *buildapiclient.Client) error {
		_, listErr := client.ListBuilds(context.Background(), false)
		return listErr
	})
	if err == nil {
		t.Fatal("expected the rejected token to be surfaced")
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Fatalf("expected one request with no alternate credential, got %d (%v)", len(got), got)
	}
}
