// Package client provides a Go client library for the automotive build API server.
package client

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	buildapi "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/catalogcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/version"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
)

// Client provides access to the build API server.
type Client struct {
	baseURL              *url.URL
	httpClient           *http.Client
	authToken            string
	observeServerVersion func(serverVersion string)
}

// New creates a new build API client with the given base URL and options.
func New(base string, opts ...Option) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("base URL must include scheme and host (e.g., https://api.example.com)")
	}
	c := &Client{
		baseURL:              u,
		httpClient:           &http.Client{}, // No global timeout to avoid aborting large uploads
		observeServerVersion: func(string) {},
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// Option is a function that configures a Client.
type Option func(*Client)

// WithHTTPClient sets a custom HTTP client for the build API client.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpClient = h } }

// WithServerVersionObserver calls observe with the version the Build API
// reports in each successful response, or "" when it reports none, as servers
// before 0.3.0 don't. Failed responses are skipped: they can come from a proxy
// in front of the Build API, which would look like a server without a version.
func WithServerVersionObserver(observe func(serverVersion string)) Option {
	return func(c *Client) { c.observeServerVersion = observe }
}

// WithAuthToken sets an authentication token for API requests.
func WithAuthToken(t string) Option { return func(c *Client) { c.authToken = t } }

// WithInsecureTLS skips TLS certificate verification (use only for testing)
func WithInsecureTLS() Option {
	return func(c *Client) {
		if c.httpClient.Transport == nil {
			// Clone default transport to preserve proxy, HTTP/2, connection pooling, and timeout settings
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			c.httpClient.Transport = transport
		} else if transport, ok := c.httpClient.Transport.(*http.Transport); ok {
			if transport.TLSClientConfig == nil {
				transport.TLSClientConfig = &tls.Config{}
			}
			transport.TLSClientConfig.InsecureSkipVerify = true
		}
	}
}

// WithCACertificate configures TLS to use a custom CA certificate
func WithCACertificate(caCertPath string) Option {
	return func(c *Client) {
		caCert, err := os.ReadFile(caCertPath)
		if err != nil {
			// If file doesn't exist, skip (will use system CAs)
			return
		}
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			// If parsing fails, skip (will use system CAs)
			return
		}
		if c.httpClient.Transport == nil {
			// Clone default transport to preserve proxy, HTTP/2, connection pooling, and timeout settings
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{
				RootCAs: caCertPool,
			}
			c.httpClient.Transport = transport
		} else if transport, ok := c.httpClient.Transport.(*http.Transport); ok {
			if transport.TLSClientConfig == nil {
				transport.TLSClientConfig = &tls.Config{}
			}
			transport.TLSClientConfig.RootCAs = caCertPool
		}
	}
}

// statusIn returns a doRequest status predicate that accepts an exact set of status codes.
func statusIn(codes ...int) func(int) bool {
	return func(code int) bool {
		return slices.Contains(codes, code)
	}
}

// doRequest performs req and validates the response status against isOK.
//
// This is the single point through which every build API call must pass:
// centralizing the status check here means a failing response is always turned
// into an HTTPError, so callers like auth.IsAuthError can reliably detect status
// codes (e.g. 401) without every call site having to remember to wrap its own
// errors.
//
// On success the response is returned with its body open for the caller to read
// and close. On failure the body is drained (up to 8 KiB) and closed here, and the
// failure is returned as an HTTPError describing action, the status, and body.
func (c *Client) doRequest(req *http.Request, action string, isOK func(statusCode int) bool) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if isOK(resp.StatusCode) {
		c.observeServerVersion(resp.Header.Get(version.Header))
		return resp, nil
	}
	// Read enough to keep a JSON error message whole.
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	_ = resp.Body.Close()
	response := newHTTPError(resp.StatusCode, "%s failed: %s: %s%s", action, resp.Status, string(b), versionNote(resp.Header))
	response.missingRoute = resp.StatusCode == http.StatusNotFound && !json.Valid(b) && !strings.Contains(resp.Header.Get("Content-Type"), "json")
	return nil, response
}

// DoJSON performs an authenticated API request and decodes its JSON response
// into out. requestPath is relative to the client's base URL; query is added
// when non-empty. body, when non-nil, is sent as JSON. okStatuses lists the
// response codes that count as success. Passing a *json.RawMessage as out
// keeps the response body verbatim, and nil discards it.
func (c *Client) DoJSON(
	ctx context.Context,
	method, requestPath string,
	query url.Values,
	body, out any,
	okStatuses ...int,
) error {
	endpoint := c.resolve(requestPath)
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	resp, err := c.doRequest(req, method+" "+requestPath, statusIn(okStatuses...))
	if err != nil {
		return err
	}
	defer closeBody(resp)

	if out == nil {
		return nil
	}
	if raw, ok := out.(*json.RawMessage); ok {
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		*raw = data
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// versionNote names both versions when a Build API of another version than
// this client answered a failed request, since the mismatch may be why it
// failed: an option the server doesn't know, or a route it doesn't have.
func versionNote(h http.Header) string {
	server := h.Get(version.Header)
	if server == "" || strings.TrimPrefix(server, "v") == strings.TrimPrefix(version.String(), "v") {
		return ""
	}
	return fmt.Sprintf(" (caib %s, Build API %s)", version.String(), server)
}

// closeBody closes resp.Body, logging a warning if closing fails.
func closeBody(resp *http.Response) {
	if err := resp.Body.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to close response body: %v\n", err)
	}
}

// CreateBuild submits a new build request to the API server.
//
//nolint:dupl // Build and Flash methods are intentionally similar but work with different types
func (c *Client) CreateBuild(ctx context.Context, req buildapi.BuildRequest) (*buildapi.BuildResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve("/v1/builds")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "create build", statusIn(http.StatusAccepted, http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.BuildResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetBuild retrieves the status and details of a specific build by name.
func (c *Client) GetBuild(ctx context.Context, name string) (*buildapi.BuildResponse, error) {
	endpoint := c.resolve(path.Join("/v1/builds", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get build", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.BuildResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteBuild deletes an image build by name.
func (c *Client) DeleteBuild(ctx context.Context, name string) error {
	return c.doBuildAction(ctx, http.MethodDelete, path.Join("/v1/builds", url.PathEscape(name)), "delete build")
}

// CancelBuild cancels an in-progress image build by name.
func (c *Client) CancelBuild(ctx context.Context, name string) error {
	return c.doBuildAction(ctx, http.MethodPost, path.Join("/v1/builds", url.PathEscape(name), "cancel"), "cancel build")
}

func (c *Client) doBuildAction(ctx context.Context, method, endpoint, action string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.resolve(endpoint), nil)
	if err != nil {
		return err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, action, statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return nil
}

// CreateBuildToken requests a fresh registry token for an internal-registry build.
//
//nolint:dupl // HTTP client methods share structural boilerplate by design
func (c *Client) CreateBuildToken(ctx context.Context, name string) (*buildapi.TokenResponse, error) {
	endpoint := c.resolve(path.Join("/v1/builds", url.PathEscape(name), "token"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "create build token", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetBuildProgress retrieves the current progress of a build.
// Returns nil, nil (no error) on 404 to handle older servers gracefully.
func (c *Client) GetBuildProgress(ctx context.Context, name string) (*buildapi.BuildProgress, error) {
	endpoint := c.resolve(path.Join("/v1/builds", url.PathEscape(name), "progress"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get build progress", statusIn(http.StatusOK, http.StatusNotFound))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	var out buildapi.BuildProgress
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListBuilds retrieves the authenticated user's builds from the API server, or
// every user's builds when allUsers is set.
func (c *Client) ListBuilds(ctx context.Context, allUsers bool) ([]buildapi.BuildListItem, error) {
	query := url.Values{"all": {strconv.FormatBool(allUsers)}}
	var out []buildapi.BuildListItem
	if err := c.listJSON(ctx, c.resolve("/v1/builds")+"?"+query.Encode(), "list builds", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// resolve joins p, an already-escaped path such as one built with
// url.PathEscape, onto the base URL. JoinPath treats p as escaped; assigning it
// to URL.Path instead would escape it a second time ("%20" becoming "%2520").
func (c *Client) resolve(p string) string {
	return c.baseURL.JoinPath(strings.TrimPrefix(p, "/")).String()
}

// CreateFlash submits a new flash request to the API server.
//
//nolint:dupl // Build and Flash methods are intentionally similar but work with different types
func (c *Client) CreateFlash(ctx context.Context, req buildapi.FlashRequest) (*buildapi.FlashResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve("/v1/flash")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "create flash", statusIn(http.StatusAccepted, http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.FlashResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetFlash retrieves the status of a specific flash job by name.
func (c *Client) GetFlash(ctx context.Context, name string) (*buildapi.FlashResponse, error) {
	endpoint := c.resolve(path.Join("/v1/flash", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get flash", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.FlashResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCatalogImage retrieves a catalog image by name.
func (c *Client) GetCatalogImage(ctx context.Context, name string) (*catalogcontract.CatalogImageResponse, error) {
	endpoint := c.resolve(path.Join("/v1/catalog/images", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get catalog image", statusIn(http.StatusOK, http.StatusNotFound))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("catalog image %q not found", name)
	}
	var out catalogcontract.CatalogImageResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListFlash retrieves a list of all flash jobs from the API server.
func (c *Client) ListFlash(ctx context.Context) ([]buildapi.FlashListItem, error) {
	var out []buildapi.FlashListItem
	if err := c.listJSON(ctx, c.resolve("/v1/flash"), "list flash", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// listJSON performs a list-style GET request and decodes a JSON array response into out.
func (c *Client) listJSON(ctx context.Context, endpoint, operation string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, operation, statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer closeBody(resp)
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return err
	}
	return nil
}

// CreateSealed submits a new sealed operation to the API server.
// The operation-specific endpoint is resolved from req.Operation.
//
//nolint:dupl // Sealed and Build methods are intentionally similar but work with different types
func (c *Client) CreateSealed(ctx context.Context, req buildapi.SealedRequest) (*buildapi.SealedResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve(buildapi.SealedOperationAPIPath(req.Operation))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "create reseal", statusIn(http.StatusAccepted, http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.SealedResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSealed retrieves the status of a sealed job by name.
// The operation determines which API path to query (e.g. /v1/reseals/:name).
func (c *Client) GetSealed(ctx context.Context, op buildapi.SealedOperation, name string) (*buildapi.SealedResponse, error) {
	endpoint := c.resolve(path.Join(buildapi.SealedOperationAPIPath(op), url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get reseal", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.SealedResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSealed retrieves a list of sealed jobs from the API server.
// The operation determines which API path to query (e.g. /v1/reseals).
func (c *Client) ListSealed(ctx context.Context, op buildapi.SealedOperation) ([]buildapi.SealedListItem, error) {
	endpoint := c.resolve(buildapi.SealedOperationAPIPath(op))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "list reseal", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out []buildapi.SealedListItem
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// Upload represents a file to upload to the build API.
type Upload struct {
	SourcePath string
	DestPath   string
}

// UploadFiles uploads files to a build's upload pod in one request, which the
// pod applies all or none of: an empty SyncUploadRequest, then the files as a
// zstd-compressed tar stream, read from disk as the request goes. Each file
// lands at its DestPath, readable but not executable, whatever its mode here.
func (c *Client) UploadFiles(ctx context.Context, name string, files []Upload) error {
	endpoint := c.resolve(path.Join("/v1/builds", url.PathEscape(name), "uploads"))
	reader, writer := io.Pipe()
	written := make(chan struct{})
	go func() {
		defer close(written)
		_ = writer.CloseWithError(writeUploads(writer, files))
	}()
	// Whatever ends the request stops the writing, which is over before the
	// files are closed for good.
	defer func() {
		_ = reader.Close()
		<-written
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "upload", statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer closeBody(resp)
	return nil
}

// writeUploads writes the body of an upload to w.
func writeUploads(w io.Writer, files []Upload) error {
	// Encode would add a newline, which the archive would start with.
	head, err := json.Marshal(buildapi.SyncUploadRequest{})
	if err != nil {
		return err
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	for _, file := range files {
		if err = writeUpload(tw, file); err != nil {
			break
		}
	}
	if err == nil {
		err = tw.Close()
	}
	if closeErr := zw.Close(); err == nil {
		err = closeErr
	}
	return err
}

func writeUpload(tw *tar.Writer, upload Upload) error {
	file, err := os.Open(upload.SourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	// Exec wrote uploads as new files, 0644 under the upload pod's umask.
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: upload.DestPath, Size: info.Size(), Mode: 0o644, ModTime: info.ModTime()}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("%s: %w", upload.SourcePath, err)
	}
	if _, err := io.Copy(tw, file); err != nil {
		return fmt.Errorf("reading %s: %w", upload.SourcePath, err)
	}
	return nil
}

// CreateContainerBuild submits a new container build request to the API server.
//
//nolint:dupl // Container build and regular build methods are intentionally similar but work with different types
func (c *Client) CreateContainerBuild(ctx context.Context, req buildapi.ContainerBuildRequest) (*buildapi.ContainerBuildResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve("/v1/container-builds")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "create container build", statusIn(http.StatusAccepted, http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.ContainerBuildResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetContainerBuild retrieves the status of a specific container build by name.
func (c *Client) GetContainerBuild(ctx context.Context, name string) (*buildapi.ContainerBuildResponse, error) {
	endpoint := c.resolve(path.Join("/v1/container-builds", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get container build", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var out buildapi.ContainerBuildResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListContainerBuilds retrieves a list of all container builds from the API server.
func (c *Client) ListContainerBuilds(ctx context.Context) ([]buildapi.ContainerBuildListItem, error) {
	var out []buildapi.ContainerBuildListItem
	if err := c.listJSON(ctx, c.resolve("/v1/container-builds"), "list container builds", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// UploadContainerBuildContext uploads a tarball of the build context to the API server.
func (c *Client) UploadContainerBuildContext(ctx context.Context, name string, tarball io.Reader) error {
	endpoint := c.resolve(path.Join("/v1/container-builds", url.PathEscape(name), "upload"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, tarball)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "upload context", statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer closeBody(resp)
	return nil
}

// GetOperatorConfig retrieves the operator configuration for CLI validation.
func (c *Client) GetOperatorConfig(ctx context.Context) (*buildapi.OperatorConfigResponse, error) {
	endpoint := c.resolve("/v1/config")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get config", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	var config buildapi.OperatorConfigResponse
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &config, nil
}

// CreateWorkspace creates a new developer workspace.
func (c *Client) CreateWorkspace(ctx context.Context, req buildapi.WorkspaceRequest) (*buildapi.WorkspaceResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve("/v1/workspaces")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "create workspace", statusIn(http.StatusCreated))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var ws buildapi.WorkspaceResponse
	if err := json.NewDecoder(resp.Body).Decode(&ws); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &ws, nil
}

// ListWorkspaces lists all workspaces.
func (c *Client) ListWorkspaces(ctx context.Context) ([]buildapi.WorkspaceResponse, error) {
	endpoint := c.resolve("/v1/workspaces")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "list workspaces", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var workspaces []buildapi.WorkspaceResponse
	if err := json.NewDecoder(resp.Body).Decode(&workspaces); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return workspaces, nil
}

// GetWorkspace gets a workspace by name.
func (c *Client) GetWorkspace(ctx context.Context, name string) (*buildapi.WorkspaceResponse, error) {
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "get workspace", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var ws buildapi.WorkspaceResponse
	if err := json.NewDecoder(resp.Body).Decode(&ws); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &ws, nil
}

// StartWorkspace starts a stopped workspace.
func (c *Client) StartWorkspace(ctx context.Context, name string) (*buildapi.WorkspaceResponse, error) {
	return c.workspaceAction(ctx, name, "start")
}

// StopWorkspace stops a running workspace, preserving its storage.
func (c *Client) StopWorkspace(ctx context.Context, name string) (*buildapi.WorkspaceResponse, error) {
	return c.workspaceAction(ctx, name, "stop")
}

// SetWorkspaceLease updates the lease ID on a workspace.
func (c *Client) SetWorkspaceLease(ctx context.Context, name, leaseID string) error {
	body := fmt.Sprintf(`{"leaseID":%q}`, leaseID)
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name), "lease"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "set workspace lease", func(code int) bool { return code < http.StatusBadRequest })
	if err != nil {
		return err
	}
	defer closeBody(resp)
	return nil
}

// workspaceAction performs a POST to /v1/workspaces/:name/:action and decodes a WorkspaceResponse.
func (c *Client) workspaceAction(ctx context.Context, name, action string) (*buildapi.WorkspaceResponse, error) {
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name), action))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, action+" workspace", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var ws buildapi.WorkspaceResponse
	if err := json.NewDecoder(resp.Body).Decode(&ws); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &ws, nil
}

// DeleteWorkspace deletes a workspace by name.
func (c *Client) DeleteWorkspace(ctx context.Context, name string) error {
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name)))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(req, "delete workspace", statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return nil
}

// SyncPlan sends a file manifest and returns which files need uploading.
func (c *Client) SyncPlan(ctx context.Context, name string, req buildapi.SyncPlanRequest) (*buildapi.SyncPlanResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name), "sync", "plan"))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "sync plan", statusIn(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var plan buildapi.SyncPlanResponse
	if err := json.NewDecoder(resp.Body).Decode(&plan); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &plan, nil
}

// SyncWorkspace uploads archive, a zstd-compressed tar stream, to a
// workspace, and deletes
// req.Delete from it as the upload applies. The workspace applies all of it
// or none.
func (c *Client) SyncWorkspace(ctx context.Context, name string, req buildapi.SyncUploadRequest, archive io.Reader) error {
	head, err := json.Marshal(req)
	if err != nil {
		return err
	}
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name), "sync"))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, io.MultiReader(bytes.NewReader(head), archive))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	if c.authToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	resp, err := c.doRequest(httpReq, "sync workspace", statusIn(http.StatusOK))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return nil
}

// ShellWorkspace opens an interactive shell via WebSocket.
// Returns the raw WebSocket connection for the caller to read/write.
func (c *Client) ShellWorkspace(ctx context.Context, name string) (*websocket.Conn, error) {
	endpoint := c.resolve(path.Join("/v1/workspaces", url.PathEscape(name), "shell"))
	// Convert http(s) to ws(s)
	wsURL := strings.Replace(strings.Replace(endpoint, "https://", "wss://", 1), "http://", "ws://", 1)

	header := http.Header{}
	if c.authToken != "" {
		header.Set("Authorization", "Bearer "+c.authToken)
	}

	dialer := websocket.Dialer{}
	if t, ok := c.httpClient.Transport.(*http.Transport); ok && t.TLSClientConfig != nil {
		dialer.TLSClientConfig = t.TLSClientConfig
	}

	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			return nil, newHTTPError(resp.StatusCode, "shell websocket failed (%s): %s", resp.Status, string(b))
		}
		return nil, fmt.Errorf("shell websocket failed: %w", err)
	}
	return conn, nil
}
