package caibcommon

import (
	"errors"
	"fmt"
	"net"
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
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkAutoTokenTransport guards credentials caib found by itself — the cached
// OIDC session and kubeconfig tokens, which are usually cluster-wide — from
// being sent unencrypted. They go only over HTTPS, to a loopback server, or
// when the user opted in. Tokens passed explicitly with --token or CAIB_TOKEN
// are not checked here: the user chose to send them.
func checkAutoTokenTransport(serverURL string) error {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		// HTTPS, or a URL the client will reject on its own.
		return nil
	}
	if isLoopbackHost(u.Hostname()) || allowInsecureHTTP.Load() {
		return nil
	}
	return fmt.Errorf("%w to %s: use an https:// server URL, pass the token explicitly with --token or %s, "+
		"or pass --allow-insecure-http (env: %s) to accept that it can be intercepted",
		ErrPlaintextAutoToken, u.Host, "CAIB_TOKEN", AllowInsecureHTTPEnv)
}
