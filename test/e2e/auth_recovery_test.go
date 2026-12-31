/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"

	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega
)

// authRecoveryAttempt deliberately stores source labels, never bearer tokens,
// so failed assertions and CI artifacts do not expose valid credentials.
type authRecoveryAttempt struct {
	Source string
	Status int
}

type authRecoveryProxy struct {
	URL      string
	mu       sync.Mutex
	recorded []authRecoveryAttempt
}

// newAuthRecoveryProxy observes one API endpoint while forwarding every request
// unchanged to the real Build API. Authentication decisions, OIDC configuration,
// and response bodies come from the deployed server, not a stub.
// tokens maps each fixture token to a safe source label used in assertions.
func newAuthRecoveryProxy(requestPath string, tokens map[string]string) *authRecoveryProxy {
	target, err := url.Parse(caibServer)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	transport := newInsecureHTTPClient().Transport.(*http.Transport)
	transport.ResponseHeaderTimeout = defaultHTTPClientTimeout
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport

	recorder := &authRecoveryProxy{}
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.Method != http.MethodGet || resp.Request.URL.Path != requestPath {
			return nil
		}
		source := "unknown"
		for token, label := range tokens {
			if resp.Request.Header.Get("Authorization") == "Bearer "+token {
				source = label
				break
			}
		}
		recorder.mu.Lock()
		recorder.recorded = append(recorder.recorded, authRecoveryAttempt{
			Source: source, Status: resp.StatusCode,
		})
		recorder.mu.Unlock()
		return nil
	}

	server := httptest.NewServer(proxy)
	recorder.URL = server.URL
	DeferCleanup(func() {
		server.Close()
		transport.CloseIdleConnections()
		_, _ = fmt.Fprintf(GinkgoWriter, "API authentication attempts: %+v\n", recorder.attempts())
	})
	return recorder
}

func (p *authRecoveryProxy) attempts() []authRecoveryAttempt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]authRecoveryAttempt(nil), p.recorded...)
}
