package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	buildapi "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func TestTestRunMethods(t *testing.T) {
	since := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, want, answer string
		status             int
		call               func(*Client) (string, error)
	}{
		{"create", `POST /v1/tests {"imageRef":"quay.io/org/disk:v1","clientConfig":"eA=="}`, `{"name":"demo"}`, http.StatusAccepted,
			func(c *Client) (string, error) {
				run, err := c.CreateTestRun(t.Context(), buildapi.TestRunRequest{ImageRef: "quay.io/org/disk:v1", ClientConfig: "eA=="})
				return run.Name, err
			}},
		{"get", "GET /v1/tests/demo ", `{"name":"demo"}`, http.StatusOK,
			func(c *Client) (string, error) {
				run, err := c.GetTestRun(t.Context(), "demo")
				return run.Name, err
			}},
		{"list", "GET /v1/tests?all=true&build=b&digest=sha256%3Aa&target=ride4 ", `[{"name":"demo"}]`, http.StatusOK,
			func(c *Client) (string, error) {
				runs, err := c.ListTestRuns(t.Context(), TestRunFilter{AllUsers: true, Build: "b", Digest: "sha256:a", Target: "ride4"})
				return runs[0].Name, err
			}},
		{"list own", "GET /v1/tests?all=false ", `[{"name":"demo"}]`, http.StatusOK,
			func(c *Client) (string, error) {
				runs, err := c.ListTestRuns(t.Context(), TestRunFilter{})
				return runs[0].Name, err
			}},
		{"cancel", "POST /v1/tests/demo/cancel ", "{}", http.StatusOK,
			func(c *Client) (string, error) { return "demo", c.CancelTestRun(t.Context(), "demo") }},
		{"delete", "DELETE /v1/tests/demo ", "{}", http.StatusOK,
			func(c *Client) (string, error) { return "demo", c.DeleteTestRun(t.Context(), "demo") }},
		{"logs", "GET /v1/tests/demo/logs?follow=true ", "demo", http.StatusOK,
			func(c *Client) (string, error) { return readLogs(c, t, time.Time{}) }},
		{"logs since", "GET /v1/tests/demo/logs?follow=true&since=2026-12-23T10%3A00%3A00Z ", "demo", http.StatusOK,
			func(c *Client) (string, error) { return readLogs(c, t, since) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got, token string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				got, token = r.Method+" "+r.URL.String()+" "+string(body), r.Header.Get("Authorization")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.answer)
			}))
			defer server.Close()
			api, err := New(server.URL, WithAuthToken("secret"))
			if err != nil {
				t.Fatal(err)
			}
			name, err := tc.call(api)
			if err != nil || name != "demo" {
				t.Fatalf("answer %q, err %v", name, err)
			}
			if got != tc.want || token != "Bearer secret" {
				t.Errorf("request %q with %q, want %q", got, token, tc.want)
			}
		})
	}
}

func readLogs(c *Client, t *testing.T, since time.Time) (string, error) {
	logs, err := c.TestRunLogs(t.Context(), "demo", since)
	if err != nil {
		return "", err
	}
	defer func() { _ = logs.Close() }()
	data, err := io.ReadAll(logs)
	return string(data), err
}
