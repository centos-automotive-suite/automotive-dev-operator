package buildapi

import (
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
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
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
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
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
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first issuer's discovery to start", func() bool {
		return oidcDiscoveryGoroutines() == before+1
	})

	config.Spec.BuildAPI.Authentication.JWT[0].Issuer.URL = "https://127.0.0.1:2"
	if err := c.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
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
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the replacement issuer's discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
}

// A refresh can be building an authenticator when shutdown takes the active
// one. Start does not wait for the watcher, so installing the new
// authenticator would leave its issuer discovery running past shutdown.
func TestRefreshAfterShutdownDiscardsNewAuthenticator(t *testing.T) {
	config, c := newJWTAuthClient(t, "https://127.0.0.1:1")
	a := &APIServer{log: logr.Discard()}

	before := oidcDiscoveryGoroutines()
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "issuer discovery to start", func() bool {
		return oidcDiscoveryGoroutines() > before
	})

	a.stopExternalJWT()
	waitFor(t, "the active authenticator's issuer discovery to stop", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})

	// A different issuer makes the refresh build an authenticator, which
	// shutdown must then discard.
	config.Spec.BuildAPI.Authentication.JWT[0].Issuer.URL = "https://127.0.0.1:2"
	if err := c.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if _, err := a.refreshAuthConfig(c, "ado"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the authenticator built after shutdown to be discarded", func() bool {
		return oidcDiscoveryGoroutines() <= before
	})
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
