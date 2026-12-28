package caibcommon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
)

func TestCheckAutoTokenTransport(t *testing.T) {
	tests := []struct {
		name    string
		server  string
		allow   bool
		wantErr bool
	}{
		{name: "https non-loopback", server: "https://build-api.example.com"},
		{name: "http non-loopback blocked", server: "http://build-api.example.com", wantErr: true},
		{name: "http non-loopback uppercase scheme blocked", server: "HTTP://build-api.example.com:8080", wantErr: true},
		{name: "http private IP blocked", server: "http://10.0.0.5:8080", wantErr: true},
		{name: "http non-loopback with opt-in", server: "http://build-api.example.com", allow: true},
		{name: "http localhost", server: "http://localhost:8080"},
		{name: "http localhost uppercase blocked", server: "http://LOCALHOST:8080", wantErr: true},
		{name: "http 127.0.0.1", server: "http://127.0.0.1:8080"},
		{name: "http 127.x loopback range", server: "http://127.1.2.3"},
		{name: "http IPv6 loopback", server: "http://[::1]:8080"},
		{name: "ws non-loopback blocked", server: "ws://build-api.example.com/shell", wantErr: true},
		{name: "ws loopback", server: "ws://localhost:8080/shell"},
		{name: "wss non-loopback", server: "wss://build-api.example.com/shell"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setAllowInsecureHTTPForTest(t, tt.allow)
			err := checkAutoTokenTransport(tt.server)
			if tt.wantErr != (err != nil) {
				t.Fatalf("checkAutoTokenTransport(%q) error = %v, wantErr %v", tt.server, err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrPlaintextAutoToken) {
				t.Fatalf("error %v is not ErrPlaintextAutoToken", err)
			}
		})
	}
}

// TestResolveAuthTokenPlaintextGuard checks that automatically found
// credentials are refused for a non-loopback http:// server, while tokens the
// user supplied explicitly are passed through.
func TestResolveAuthTokenPlaintextGuard(t *testing.T) {
	const server = "http://build-api.example.com"

	t.Run("automatic token blocked without opt-in", func(t *testing.T) {
		isolateHome(t)
		writeKubeconfigToken(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, false)

		var tok string
		_, err := ResolveAuthToken(server, &tok, false)
		if !errors.Is(err, ErrPlaintextAutoToken) {
			t.Fatalf("expected ErrPlaintextAutoToken, got %v", err)
		}
		if !strings.Contains(err.Error(), "--allow-insecure-http") {
			t.Fatalf("error should name the opt-in flag: %v", err)
		}
		if tok != "" {
			t.Fatalf("token must not be stored when blocked, got %q", tok)
		}
	})

	t.Run("explicit --token allowed", func(t *testing.T) {
		isolateHome(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, false)

		tok := "flag-token"
		got, err := ResolveAuthToken(server, &tok, false)
		if err != nil || got != "flag-token" {
			t.Fatalf("got %q, %v; want flag-token", got, err)
		}
	})

	t.Run("explicit CAIB_TOKEN allowed", func(t *testing.T) {
		isolateHome(t)
		t.Setenv("CAIB_TOKEN", "env-token")
		setAllowInsecureHTTPForTest(t, false)

		var tok string
		got, err := ResolveAuthToken(server, &tok, false)
		if err != nil || got != "env-token" {
			t.Fatalf("got %q, %v; want env-token", got, err)
		}
	})
}

// TestExecuteWithReauthPlaintextGuard covers the request paths shared by
// catalog and the other commands, against servers reachable over plain HTTP.
func TestExecuteWithReauthPlaintextGuard(t *testing.T) {
	// recorder serves 401 to every token except accepted and records each token sent.
	recorder := func(accepted string) (*httptest.Server, func() []string) {
		var mu sync.Mutex
		var sent []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/auth/config" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			mu.Lock()
			sent = append(sent, tok)
			mu.Unlock()
			if tok != accepted {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}))
		t.Cleanup(srv.Close)
		return srv, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), sent...)
		}
	}
	call := func(server string, tok *string) error {
		return ExecuteWithReauth(server, tok, false, func(c *buildapiclient.Client) error {
			_, err := c.GetBuild(context.Background(), "test")
			return err
		})
	}

	t.Run("loopback http keeps automatic kubeconfig token", func(t *testing.T) {
		isolateHome(t)
		writeKubeconfigToken(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, false)
		srv, sent := recorder("kube-token")

		var tok string
		if err := call(srv.URL, &tok); err != nil {
			t.Fatalf("loopback http should work: %v", err)
		}
		if got := sent(); len(got) != 1 || got[0] != "kube-token" {
			t.Fatalf("sent %v, want [kube-token]", got)
		}
	})

	t.Run("non-loopback http with automatic token sends nothing", func(t *testing.T) {
		isolateHome(t)
		writeKubeconfigToken(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, false)

		var tok string
		// No server listens here; the guard must refuse before any request.
		err := call("http://build-api.invalid", &tok)
		if !errors.Is(err, ErrPlaintextAutoToken) {
			t.Fatalf("expected ErrPlaintextAutoToken, got %v", err)
		}
	})

	t.Run("rejected explicit token does not fall back to automatic token", func(t *testing.T) {
		isolateHome(t)
		writeKubeconfigToken(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, false)
		srv, sent := recorder("kube-token")
		// Make the loopback test server look non-loopback to the guard.
		withLoopbackOverride(t, func(string) bool { return false })

		tok := "explicit-token"
		err := call(srv.URL, &tok)
		if !errors.Is(err, ErrPlaintextAutoToken) {
			t.Fatalf("expected ErrPlaintextAutoToken, got %v", err)
		}
		if got := sent(); len(got) != 1 || got[0] != "explicit-token" {
			t.Fatalf("sent %v, want only [explicit-token]", got)
		}
	})

	t.Run("rejected explicit token falls back with opt-in", func(t *testing.T) {
		isolateHome(t)
		writeKubeconfigToken(t)
		t.Setenv("CAIB_TOKEN", "")
		setAllowInsecureHTTPForTest(t, true)
		srv, sent := recorder("kube-token")
		withLoopbackOverride(t, func(string) bool { return false })

		tok := "explicit-token"
		if err := call(srv.URL, &tok); err != nil {
			t.Fatalf("opt-in should allow fallback: %v", err)
		}
		got := sent()
		if len(got) < 2 || got[0] != "explicit-token" || got[len(got)-1] != "kube-token" {
			t.Fatalf("sent %v, want the explicit token first and the kubeconfig token last", got)
		}
	})
}

// TestGuardRedirects checks that a client never follows a redirect to a
// non-loopback plaintext server unless the user opted in. Loopback HTTP stays
// usable for local servers.
func TestGuardRedirects(t *testing.T) {
	redirectTo := func(target string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	get := func(client *http.Client, url string) error {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer token")
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}

	t.Run("non-loopback plaintext redirect blocked", func(t *testing.T) {
		setAllowInsecureHTTPForTest(t, false)
		srv := redirectTo("http://build-api.invalid/final")
		client := srv.Client()
		GuardRedirects(client)

		if err := get(client, srv.URL); !errors.Is(err, ErrPlaintextAutoToken) {
			t.Fatalf("expected ErrPlaintextAutoToken, got %v", err)
		}
	})

	t.Run("loopback http redirect allowed", func(t *testing.T) {
		setAllowInsecureHTTPForTest(t, false)
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)
		srv := redirectTo(target.URL)
		client := srv.Client()
		GuardRedirects(client)

		if err := get(client, srv.URL); err != nil {
			t.Fatalf("loopback redirect should be followed: %v", err)
		}
	})

	t.Run("explicit plaintext server keeps its redirects", func(t *testing.T) {
		setAllowInsecureHTTPForTest(t, false)
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)
		srv := redirectTo(target.URL)
		withLoopbackOverride(t, func(string) bool { return false })
		client := srv.Client()
		GuardRedirects(client)

		if err := get(client, srv.URL); err != nil {
			t.Fatalf("a server already reached over plaintext should keep its redirects: %v", err)
		}
	})

	t.Run("secure server redirect to plaintext requires opt-in", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		t.Cleanup(srv.Close)
		withLoopbackOverride(t, func(string) bool { return false })

		for _, tt := range []struct {
			name    string
			allow   bool
			wantErr bool
		}{
			{name: "blocked", wantErr: true},
			{name: "allowed with opt-in", allow: true},
		} {
			t.Run(tt.name, func(t *testing.T) {
				setAllowInsecureHTTPForTest(t, tt.allow)
				client := srv.Client()
				GuardRedirects(client)

				err := get(client, srv.URL)
				if tt.wantErr != (err != nil) {
					t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
				}
				if err != nil && !errors.Is(err, ErrPlaintextAutoToken) {
					t.Fatalf("error %v is not ErrPlaintextAutoToken", err)
				}
			})
		}
	})
}

// TestCreateBuildAPIClientGuardsRedirects checks that clients built by the
// shared factory carry the redirect check.
func TestCreateBuildAPIClientGuardsRedirects(t *testing.T) {
	setAllowInsecureHTTPForTest(t, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://build-api.invalid/final", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	tok := "explicit-token"
	client, err := CreateBuildAPIClient(srv.URL, &tok, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.GetBuild(context.Background(), "test")
	if !errors.Is(err, ErrPlaintextAutoToken) {
		t.Fatalf("expected ErrPlaintextAutoToken, got %v", err)
	}
}

func setAllowInsecureHTTPForTest(t *testing.T, v bool) {
	t.Helper()
	prev := allowInsecureHTTP.Load()
	SetAllowInsecureHTTP(v)
	t.Cleanup(func() { SetAllowInsecureHTTP(prev) })
}

func withLoopbackOverride(t *testing.T, fn func(string) bool) {
	t.Helper()
	prev := isLoopbackHost
	isLoopbackHost = fn
	t.Cleanup(func() { isLoopbackHost = prev })
}

// writeKubeconfigToken points KUBECONFIG at a config holding the token "kube-token".
func writeKubeconfigToken(t *testing.T) {
	t.Helper()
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
}
