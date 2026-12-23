package catalog

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// newCatalogTestAPI starts a Build API that advertises an OIDC issuer and
// hands every other request to handle.
func newCatalogTestAPI(t *testing.T, handle http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	issuerSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(issuerSrv.Close)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"clientId": "test-client",
			"jwt":      []map[string]any{{"issuer": map[string]any{"url": issuerSrv.URL}}},
		})
	})
	mux.HandleFunc("/", handle)
	apiSrv := httptest.NewServer(mux)
	t.Cleanup(apiSrv.Close)
	return apiSrv, issuerSrv.URL
}

// An explicit --token or CAIB_TOKEN names the identity the caller wants. When
// the server rejects it, caib must report that rather than repeat the request,
// which may be a delete or a publish, as whoever the kubeconfig belongs to.
func TestExplicitTokenRejectedDoesNotFallBack(t *testing.T) {
	for _, source := range []string{"flag", "env"} {
		t.Run(source, func(t *testing.T) {
			setupCatalogAuthTest(t)
			writeCatalogKubeconfig(t, "kube-token")

			var recorder catalogAuthRecorder
			apiSrv, _ := newCatalogTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
				recorder.record(r)
				if r.Header.Get("Authorization") == "Bearer kube-token" {
					_, _ = w.Write([]byte(`{"items":[]}`))
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"token rejected"}`))
			})

			resetListFlagVars()
			cmd := newListCmd() // binding the flags resets serverURL and authToken
			serverURL = apiSrv.URL
			t.Cleanup(func() { serverURL, authToken = "", "" })
			if source == "flag" {
				authToken = "explicit-token"
			} else {
				t.Setenv("CAIB_TOKEN", "explicit-token")
			}

			if err := runList(cmd, nil); err == nil {
				t.Fatal("expected the rejected explicit token to be reported")
			}
			if got := recorder.snapshot(); len(got) != 1 || got[0] != "Bearer explicit-token" {
				t.Fatalf("requests = %v, want one request with the explicit token", got)
			}
		})
	}
}

// A 403 means the server knows who the caller is and refuses the operation.
// Another credential would only change who is asking.
func TestForbiddenDoesNotFallBack(t *testing.T) {
	setupCatalogAuthTest(t)
	writeCatalogKubeconfig(t, "kube-token")

	var recorder catalogAuthRecorder
	apiSrv, issuerURL := newCatalogTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"not allowed"}`))
	})
	writeCatalogTokenCache(t, issuerURL, makeCatalogTestJWT(t, issuerURL))

	resetListFlagVars()
	cmd := newListCmd()
	serverURL = apiSrv.URL
	t.Cleanup(func() { serverURL = "" })

	err := runList(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected the 403 to be reported, got %v", err)
	}
	if got := recorder.snapshot(); len(got) != 1 {
		t.Fatalf("expected one request, got %d (%v)", len(got), got)
	}
}

// Recovery repeats a POST with a new credential, so the body must be sent again
// in full rather than from a reader the first attempt already drained.
func TestPublishRecoveryResendsBody(t *testing.T) {
	setupCatalogAuthTest(t)
	writeCatalogKubeconfig(t, "kube-token")

	var (
		mu     sync.Mutex
		bodies []string
	)
	apiSrv, issuerURL := newCatalogTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/catalog/publish" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer kube-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"name":"published","phase":"Available"}`))
	})
	writeCatalogTokenCache(t, issuerURL, makeCatalogTestJWT(t, issuerURL))

	cmd := newPublishCmd()
	serverURL = apiSrv.URL
	t.Cleanup(func() { serverURL = "" })
	publishCatalogName, publishTags = "published", []string{"release"}
	t.Cleanup(func() { publishCatalogName, publishTags = "", nil })

	if err := runPublish(cmd, []string{"source-build"}); err != nil {
		t.Fatalf("expected publish to recover with the kubeconfig token, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("expected two publish requests, got %d", len(bodies))
	}
	if bodies[0] != bodies[1] || !strings.Contains(bodies[1], `"imageBuildName":"source-build"`) {
		t.Fatalf("retried body differs from the first or lost its content:\nfirst: %s\nretry: %s", bodies[0], bodies[1])
	}
}

// Catalog names are escaped once on the way out; the server must see the name
// the user typed, not an escaped copy of it.
func TestGetEscapesNameOnce(t *testing.T) {
	setupCatalogAuthTest(t)
	t.Setenv("CAIB_TOKEN", "explicit-token")

	var gotEscaped, gotPath string
	apiSrv, _ := newCatalogTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		gotEscaped, gotPath = r.URL.EscapedPath(), r.URL.Path
		_, _ = w.Write([]byte(`{"name":"my image"}`))
	})

	cmd := newGetCmd()
	serverURL = apiSrv.URL
	t.Cleanup(func() { serverURL = "" })

	_ = captureStdout(t, func() {
		if err := runGet(cmd, []string{"my image"}); err != nil {
			t.Fatal(err)
		}
	})
	if gotEscaped != "/v1/catalog/images/my%20image" || gotPath != "/v1/catalog/images/my image" {
		t.Fatalf("server saw escaped path %q (decoded %q), want /v1/catalog/images/my%%20image", gotEscaped, gotPath)
	}
}
