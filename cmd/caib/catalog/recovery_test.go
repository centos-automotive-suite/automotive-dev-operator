package catalog

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/auth"
)

func makeCatalogTestJWT(t *testing.T, issuer string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(map[string]any{
		"sub": "test-user",
		"iss": issuer,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func writeCatalogKubeconfig(t *testing.T, token string) {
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

func writeCatalogTokenCache(t *testing.T, issuer, token string) {
	t.Helper()
	cacheDir := filepath.Join(os.Getenv("HOME"), ".cache", "caib")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(auth.TokenCache{
		Token:     token,
		ExpiresAt: time.Now().Add(time.Hour),
		Issuer:    issuer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "token.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type catalogAuthRecorder struct {
	mu      sync.Mutex
	headers []string
}

func (r *catalogAuthRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.headers = append(r.headers, req.Header.Get("Authorization"))
}

func (r *catalogAuthRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headers...)
}

func newCatalogAuthServer(t *testing.T, acceptedToken string, recorder *catalogAuthRecorder) (*httptest.Server, string) {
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
	mux.HandleFunc("/v1/catalog/images", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		if acceptedToken != "" && r.Header.Get("Authorization") == "Bearer "+acceptedToken {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token rejected"}`))
	})
	apiSrv := httptest.NewServer(mux)
	t.Cleanup(apiSrv.Close)
	return apiSrv, issuerSrv.URL
}

func setupCatalogAuthTest(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("CAIB_TOKEN", "")
}

func TestListRecoversFromRejectedCachedToken(t *testing.T) {
	setupCatalogAuthTest(t)
	writeCatalogKubeconfig(t, "kube-token")

	var recorder catalogAuthRecorder
	apiSrv, issuerURL := newCatalogAuthServer(t, "kube-token", &recorder)
	cachedToken := makeCatalogTestJWT(t, issuerURL)
	writeCatalogTokenCache(t, issuerURL, cachedToken)

	resetListFlagVars()
	cmd := newListCmd()
	serverURL = apiSrv.URL
	t.Cleanup(func() { serverURL = "" })

	if err := runList(cmd, nil); err != nil {
		t.Fatalf("expected catalog list to recover with the kubeconfig token, got %v", err)
	}

	got := recorder.snapshot()
	if len(got) != 2 {
		t.Fatalf("expected two catalog requests, got %d (%v)", len(got), got)
	}
	if got[0] != "Bearer "+cachedToken {
		t.Errorf("first request used %q, want the cached token", got[0])
	}
	if got[1] != "Bearer kube-token" {
		t.Errorf("second request used %q, want the kubeconfig token", got[1])
	}
}

func TestListReportsUnrecoverableRejectedToken(t *testing.T) {
	setupCatalogAuthTest(t)
	writeCatalogKubeconfig(t, "also-rejected")

	var recorder catalogAuthRecorder
	apiSrv, issuerURL := newCatalogAuthServer(t, "", &recorder)
	cachedToken := makeCatalogTestJWT(t, issuerURL)
	writeCatalogTokenCache(t, issuerURL, cachedToken)

	resetListFlagVars()
	cmd := newListCmd()
	serverURL = apiSrv.URL
	t.Cleanup(func() { serverURL = "" })

	if err := runList(cmd, nil); err == nil {
		t.Fatal("expected the rejected credentials to be reported")
	}

	got := recorder.snapshot()
	if len(got) != 2 {
		t.Fatalf("expected exactly two credential attempts, got %d (%v)", len(got), got)
	}
	if got[0] != "Bearer "+cachedToken || got[1] != "Bearer also-rejected" {
		t.Fatalf("credential attempts = %v, want cached token then kubeconfig token", got)
	}
}
