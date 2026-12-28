package caibcommon

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
)

// AllowInsecureHTTPEnv is the environment variable equivalent of --allow-insecure-http.
const AllowInsecureHTTPEnv = "CAIB_ALLOW_INSECURE_HTTP"

// ErrPlaintextAutoToken means caib refused to send a credential it found on its
// own (OIDC session or kubeconfig) to a non-loopback server over plain HTTP.
var ErrPlaintextAutoToken = errors.New("refusing to send automatically resolved credentials over plaintext HTTP")

var allowInsecureHTTP atomic.Bool

// SetAllowInsecureHTTP records whether the user opted in, with
// --allow-insecure-http, to sending automatically resolved credentials over
// plain HTTP to a non-loopback server. The flag's default comes from
// AllowInsecureHTTPEnv, so the flag alone decides and an explicit
// --allow-insecure-http=false overrides the environment.
func SetAllowInsecureHTTP(allow bool) { allowInsecureHTTP.Store(allow) }

// isLoopbackHost reports whether host names this machine. A variable so tests
// can treat an httptest server as remote.
var isLoopbackHost = func(host string) bool {
	// Exact match: Go's HTTP proxy bypass also matches only the literal
	// "localhost". An uppercase variant would be sent through HTTP_PROXY, so it
	// must not get the loopback exemption here.
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isPlaintextNonLoopback reports whether u is an http:// or ws:// URL whose
// host is not this machine.
func isPlaintextNonLoopback(u *url.URL) bool {
	if u == nil {
		return false
	}
	// ws:// is plaintext just like http:// (caib workspace shell uses it); wss://
	// is TLS like https:// and needs no check.
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "ws") {
		return false
	}
	return !isLoopbackHost(u.Hostname())
}

// checkAutoTokenTransport guards credentials caib found by itself — the cached
// OIDC session and kubeconfig tokens, which are usually cluster-wide — from
// being sent unencrypted. They go only over HTTPS, to a loopback server, or
// when the user opted in. Tokens passed explicitly with --token or CAIB_TOKEN
// are not checked here: the user chose to send them.
func checkAutoTokenTransport(serverURL string) error {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		// Let the client report a malformed URL.
		return nil
	}
	if !isPlaintextNonLoopback(u) || allowInsecureHTTP.Load() {
		return nil
	}
	return fmt.Errorf("%w to %s: use an https:// server URL, pass the token explicitly with --token or %s, "+
		"or pass --allow-insecure-http (env: %s) to accept that it can be intercepted",
		ErrPlaintextAutoToken, u.Host, "CAIB_TOKEN", AllowInsecureHTTPEnv)
}

// GuardRedirects makes client apply the plaintext transport check to every
// redirect hop. A redirect target is not a server the user named, so a secure
// server may not redirect a token to a non-loopback plaintext one unless the
// user passed --allow-insecure-http. A server the user already reached over
// non-loopback plaintext is different: only an explicit --token/CAIB_TOKEN (or
// the opt-in) can have reached it, so its redirects keep the default behavior.
func GuardRedirects(client *http.Client) {
	if client == nil {
		return
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// Match net/http's default limit, which a custom CheckRedirect replaces.
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 && isPlaintextNonLoopback(via[0].URL) {
			return nil
		}
		return checkAutoTokenTransport(req.URL.String())
	}
}
