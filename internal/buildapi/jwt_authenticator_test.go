package buildapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	apiserverv1beta1 "k8s.io/apiserver/pkg/apis/apiserver/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func oidcIssuer(url, ca string) apiserverv1beta1.JWTAuthenticator {
	return apiserverv1beta1.JWTAuthenticator{
		Issuer: apiserverv1beta1.Issuer{URL: url, Audiences: []string{"ado"}, CertificateAuthority: ca},
		ClaimMappings: apiserverv1beta1.ClaimMappings{
			Username: apiserverv1beta1.PrefixedClaimOrExpression{Claim: "sub", Prefix: new("")},
		},
	}
}

// An issuer's authenticator discovers its provider in the background until its
// context ends. A failed refresh is retried every poll interval, so when a
// later issuer fails, the authenticators already started must stop, or each
// retry leaves another one polling its issuer for good.
func TestFailedJWTAuthenticatorStopsTheIssuersItStarted(t *testing.T) {
	before := oidcDiscoveryGoroutines()
	// Nothing listens on these ports, so discovery keeps failing and retrying.
	_, _, err := newJWTAuthenticator(t.Context(), AuthenticationConfiguration{JWT: []apiserverv1beta1.JWTAuthenticator{
		oidcIssuer("https://127.0.0.1:1", ""),
		oidcIssuer("https://127.0.0.1:2", "not a certificate"),
	}})
	if err == nil {
		t.Fatal("built an authenticator with an invalid CA")
	}
	waitFor(t, "the failed construction's issuer discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// The stop function handed back with an authenticator ends the issuer
// discovery its context keeps alive, so a replaced authenticator leaves no
// poller behind.
func TestJWTAuthenticatorStopEndsIssuerDiscovery(t *testing.T) {
	before := oidcDiscoveryGoroutines()
	authn, stop, err := newJWTAuthenticator(t.Context(), AuthenticationConfiguration{JWT: []apiserverv1beta1.JWTAuthenticator{
		oidcIssuer("https://127.0.0.1:1", ""),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if authn == nil || stop == nil {
		t.Fatal("want an authenticator and its stop function")
	}
	waitFor(t, "issuer discovery to start", func() bool {
		return oidcDiscoveryGoroutines() > before
	})
	stop()
	waitFor(t, "issuer discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// newJWTAuthClient returns a client holding an OperatorConfig whose one JWT
// issuer is issuerURL, and the OperatorConfig that client holds.
func newJWTAuthClient(t *testing.T, issuerURL string) (*automotivev1alpha1.OperatorConfig, client.WithWatch) {
	t.Helper()
	scheme := k8sruntime.NewScheme()
	if err := automotivev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	config := &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "ado"},
		Spec: automotivev1alpha1.OperatorConfigSpec{BuildAPI: &automotivev1alpha1.BuildAPIConfig{
			Authentication: &automotivev1alpha1.AuthenticationConfig{
				JWT: []automotivev1alpha1.JWTAuthenticatorConfig{{
					Issuer: automotivev1alpha1.JWTIssuerConfig{
						URL:       issuerURL,
						Audiences: []string{"ado"},
					},
					ClaimMappings: apiserverv1beta1.ClaimMappings{
						Username: apiserverv1beta1.PrefixedClaimOrExpression{Claim: "sub", Prefix: new("")},
					},
				}},
			},
		}},
	}
	return config, fake.NewClientBuilder().WithScheme(scheme).WithObjects(config).Build()
}

// A refresh that replaces or clears the configured issuers must stop the old
// authenticator's discovery. Otherwise an issuer whose discovery fails keeps
// retrying every 10s and logging errors for a config no longer active.
func TestRefreshStopsSupersededIssuerDiscovery(t *testing.T) {
	config, c := newJWTAuthClient(t, "https://127.0.0.1:1")
	a := &APIServer{log: logr.Discard()}

	before := oidcDiscoveryGoroutines()
	if _, err := a.refreshAuthConfig(t.Context(), c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "issuer discovery to start", func() bool {
		return oidcDiscoveryGoroutines() > before
	})

	// Clearing the authentication config must stop the old authenticator.
	config.Spec.BuildAPI.Authentication = nil
	if err := c.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if _, err := a.refreshAuthConfig(t.Context(), c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the cleared authenticator's issuer discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// Replacing issuer A with issuer B must stop A's discovery and leave B's
// running. A leaked first issuer would keep a second discovery goroutine alive
// for as long as its retry loop runs.
func TestRefreshReplacesIssuerDiscovery(t *testing.T) {
	config, c := newJWTAuthClient(t, "https://127.0.0.1:1")
	a := &APIServer{log: logr.Discard()}

	before := oidcDiscoveryGoroutines()
	if _, err := a.refreshAuthConfig(t.Context(), c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first issuer's discovery to start", func() bool {
		return oidcDiscoveryGoroutines() == before+1
	})

	config.Spec.BuildAPI.Authentication.JWT[0].Issuer.URL = "https://127.0.0.1:2"
	if err := c.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if _, err := a.refreshAuthConfig(t.Context(), c, "ado"); err != nil {
		t.Fatal(err)
	}
	// Exactly one discovery goroutine remains, so the first issuer stopped and
	// the replacement took over.
	waitFor(t, "the first issuer's discovery to stop and the second's to run", func() bool {
		return oidcDiscoveryGoroutines() == before+1
	})

	// Clearing the config stops the replacement too.
	config.Spec.BuildAPI.Authentication = nil
	if err := c.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if _, err := a.refreshAuthConfig(t.Context(), c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the replacement issuer's discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// A request that copied an authenticator keeps it running across a config
// change; the authenticator stops only once that request finishes.
func TestRetiredAuthenticatorStopsAfterItsLastRequest(t *testing.T) {
	stopped := make(chan struct{})
	external := &externalAuthenticator{stop: func() { close(stopped) }}

	external.acquire()
	external.retire()
	select {
	case <-stopped:
		t.Fatal("authenticator stopped while a request was still using it")
	default:
	}

	external.release()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("authenticator did not stop after its last request finished")
	}
}

// A refresh whose context is canceled after it read the config, as when Start
// shuts down mid-refresh, discards the authenticator it built rather than
// installing it after shutdown retired the active one.
func TestCanceledRefreshDiscardsNewAuthenticator(t *testing.T) {
	_, base := newJWTAuthClient(t, "https://127.0.0.1:1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := interceptor.NewClient(base, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := c.Get(ctx, key, obj, opts...)
			if _, ok := obj.(*automotivev1alpha1.OperatorConfig); ok {
				cancel()
			}
			return err
		},
	})
	a := &APIServer{log: logr.Discard()}

	before := oidcDiscoveryGoroutines()
	if _, err := a.refreshAuthConfig(ctx, c, "ado"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got error %v, want %v", err, context.Canceled)
	}
	if a.externalJWT != nil || a.authConfig != nil {
		t.Fatal("a canceled refresh installed its config")
	}
	waitFor(t, "the discarded authenticator's issuer discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// Start retires the active authenticator when it shuts down, and returns
// promptly even while the watcher's refresh is stuck: here the API server
// accepts requests and never answers, so API discovery, which ignores
// cancellation, blocks the refresh.
func TestStartRetiresAuthenticatorOnShutdown(t *testing.T) {
	requested := make(chan struct{}, 1)
	unblock := make(chan struct{})
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		<-unblock
	}))
	t.Cleanup(apiServer.Close)
	t.Cleanup(func() { close(unblock) })

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: %q}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
`, apiServer.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	stopped := make(chan struct{})
	a := &APIServer{
		log:         logr.Discard(),
		addr:        "127.0.0.1:0",
		server:      &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()},
		externalJWT: &externalAuthenticator{stop: func() { close(stopped) }},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Start(ctx) }()

	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher never queried the API server")
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not return while the watcher's refresh was stuck")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("Start returned without retiring the active authenticator")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within 3s (%d discovery goroutines)", what, oidcDiscoveryGoroutines())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// oidcDiscoveryGoroutines counts the goroutines OIDC authenticators run to
// discover their issuers.
func oidcDiscoveryGoroutines() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for stack := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(stack, "authenticator/token/oidc.New.func") {
			count++
		}
	}
	return count
}
