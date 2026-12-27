package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"time"

	buildapi "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func (c *Client) testRunRequest(ctx context.Context, method, endpoint, action string, body io.Reader, status int) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	return c.doRequest(req, action, statusIn(status))
}

func decodeTestRun(resp *http.Response) (*buildapi.TestRun, error) {
	defer closeBody(resp)
	var run buildapi.TestRun
	if err := json.NewDecoder(resp.Body).Decode(&run); err != nil {
		return nil, err
	}
	return &run, nil
}

// CreateTestRun starts a test of an image on a board.
func (c *Client) CreateTestRun(ctx context.Context, request buildapi.TestRunRequest) (*buildapi.TestRun, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	resp, err := c.testRunRequest(ctx, http.MethodPost, c.resolve("/v1/tests"), "create test run", bytes.NewReader(body), http.StatusAccepted)
	if err != nil {
		return nil, err
	}
	return decodeTestRun(resp)
}

// GetTestRun retrieves a test run.
func (c *Client) GetTestRun(ctx context.Context, name string) (*buildapi.TestRun, error) {
	resp, err := c.testRunRequest(ctx, http.MethodGet, c.resolve(testRunPath(name)), "get test run", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return decodeTestRun(resp)
}

// TestRunFilter selects test runs. Empty fields match every run.
type TestRunFilter struct {
	// AllUsers includes the runs of other requesters.
	AllUsers bool
	Build    string
	Digest   string
	Target   string
}

// ListTestRuns lists test runs, newest first.
func (c *Client) ListTestRuns(ctx context.Context, filter TestRunFilter) ([]buildapi.TestRun, error) {
	query := url.Values{"all": {strconv.FormatBool(filter.AllUsers)}}
	for name, value := range map[string]string{"build": filter.Build, "digest": filter.Digest, "target": filter.Target} {
		if value != "" {
			query.Set(name, value)
		}
	}
	var runs []buildapi.TestRun
	if err := c.listJSON(ctx, c.resolve("/v1/tests")+"?"+query.Encode(), "list test runs", &runs); err != nil {
		return nil, err
	}
	return runs, nil
}

// CancelTestRun requests cancellation of a test run; repeated calls are safe.
func (c *Client) CancelTestRun(ctx context.Context, name string) error {
	return c.doBuildAction(ctx, http.MethodPost, testRunPath(name)+"/cancel", "cancel test run")
}

// DeleteTestRun deletes a finished test run.
func (c *Client) DeleteTestRun(ctx context.Context, name string) error {
	return c.doBuildAction(ctx, http.MethodDelete, testRunPath(name), "delete test run")
}

// TestRunLogs follows a test run's logs, from the beginning if since is zero.
// They are complete once a buildcontract.LogStreamCompleted line arrives.
func (c *Client) TestRunLogs(ctx context.Context, name string, since time.Time) (io.ReadCloser, error) {
	query := url.Values{"follow": {"true"}}
	if !since.IsZero() {
		query.Set("since", since.Format(time.RFC3339))
	}
	resp, err := c.testRunRequest(ctx, http.MethodGet, c.resolve(testRunPath(name)+"/logs")+"?"+query.Encode(), "get test run logs", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func testRunPath(name string) string {
	return path.Join("/v1/tests", url.PathEscape(name))
}
