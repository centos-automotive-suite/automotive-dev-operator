package buildapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/featuregates"
	"github.com/containers/image/v5/types"
	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var (
	diskDigest = "sha256:" + strings.Repeat("a", 64)
	tagDigest  = "sha256:" + strings.Repeat("b", 64)
)

const jmpConfig = "endpoint: grpc.example.com:443"

func testRunsConfig(change func(*api.OperatorConfigSpec)) *api.OperatorConfig {
	config := &api.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
		Spec: api.OperatorConfigSpec{
			FeatureGates: map[string]bool{string(featuregates.TestRuns): true},
			OSBuilds:     &api.OSBuildsConfig{ClusterRegistryRoute: "registry.example.com"},
			Jumpstarter: &api.JumpstarterConfig{TargetMappings: map[string]api.JumpstarterTargetMapping{
				"ride4": {Selector: "board=ride4"},
				"slow":  {Selector: "board=slow", Test: &api.BootCheckConfig{BootTimeoutSeconds: 1800}},
			}},
		},
	}
	if change != nil {
		change(&config.Spec)
	}
	return config
}

// newTestRunServer serves from k8s. The registry has every tag at tagDigest, and
// images built for ride4.
func newTestRunServer(t *testing.T, k8s client.Client, change func(*apiDependencies)) *APIServer {
	t.Helper()
	t.Setenv("BUILD_API_NAMESPACE", "test-ns")
	original := readImageAnnotationsFn
	t.Cleanup(func() { readImageAnnotationsFn = original })
	readImageAnnotationsFn = func(_ context.Context, ref string, _ *types.SystemContext) (map[string]string, error) {
		if strings.Contains(ref, "unlabelled") {
			return nil, nil
		}
		return map[string]string{oci.Get().AnnotationKey("target"): "ride4"}, nil
	}
	return newTestServer(t, func(deps *apiDependencies) {
		deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return k8s, nil }
		deps.loadOperatorConfig = loadOperatorConfig
		deps.imageDigest = func(_ context.Context, ref string, _ *types.SystemContext) (string, error) {
			if strings.Contains(ref, "missing") {
				return "", errors.New("manifest unknown")
			}
			return tagDigest, nil
		}
		if change != nil {
			change(deps)
		}
	})
}

// callTestRuns sends a request to the TestRun routes as requester.
func callTestRuns(server *APIServer, requester, method, path string, body any) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("requester", requester) })
	server.registerTestRunRoutes(router.Group("/v1/tests"))
	encoded, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(method, "/v1/tests"+path, strings.NewReader(string(encoded))))
	return response
}

func testRunRequest(change func(*buildcontract.TestRunRequest)) buildcontract.TestRunRequest {
	req := buildcontract.TestRunRequest{
		Name:         "demo",
		ImageRef:     "quay.io/org/disk@" + diskDigest,
		Target:       "ride4",
		ClientConfig: base64.StdEncoding.EncodeToString([]byte(jmpConfig)),
	}
	if change != nil {
		change(&req)
	}
	return req
}

func diskBuild(name, owner, kind, url string) *api.ImageBuild {
	build := &api.ImageBuild{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "test-ns", Annotations: map[string]string{labels.RequestedBy: owner}},
		Spec:       api.ImageBuildSpec{AIB: &api.AIBSpec{Target: "slow"}},
		Status:     api.ImageBuildStatus{Phase: "Completed"},
	}
	if url != "" {
		build.Status.Artifacts = []api.ArtifactStatus{{Kind: kind, URL: url, Digest: diskDigest}}
	}
	return build
}

func catalogEntry(name, url, digest string, phase api.CatalogImagePhase) *api.CatalogImage {
	return &api.CatalogImage{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "test-ns"},
		Spec:       api.CatalogImageSpec{RegistryURL: url, Digest: digest},
		Status:     api.CatalogImageStatus{Phase: phase},
	}
}

func gitSecret(name, owner, host string) *corev1.Secret {
	secret := ownedSecret(name, owner)
	secret.Annotations[api.GitCredentialsHostAnnotation] = host
	secret.Type = corev1.SecretTypeBasicAuth
	secret.Data = map[string][]byte{"username": []byte("me"), "password": []byte("token")}
	return secret
}

func testRunFixtures() []client.Object {
	return []client.Object{
		diskBuild("mine", "alice", "disk", "quay.io/org/built:v1"),
		diskBuild("theirs", "bob", "disk", "quay.io/org/built:v1"),
		diskBuild("unfinished", "alice", "", ""),
		diskBuild("container-only", "alice", "container", "quay.io/org/os:v1"),
		diskBuild("internal", "alice", "disk", defaultInternalRegistryURL+"/test-ns/internal:disk"),
		catalogEntry("pinned", "quay.io/org/catalog:v1", diskDigest, api.CatalogImagePhaseAvailable),
		catalogEntry("tagged", "quay.io/org/catalog:v1", "", api.CatalogImagePhaseAvailable),
		catalogEntry("gone", "quay.io/org/catalog:v1", diskDigest, api.CatalogImagePhaseUnavailable),
		gitSecret("my-git", "alice", "https://example.com"),
		gitSecret("their-git", "bob", "https://example.com"),
	}
}

func TestCreateTestRun(t *testing.T) {
	suite := func(credentials string) *api.TestSuite {
		return &api.TestSuite{
			Command: []string{"pytest", "-v"},
			Git:     &api.TestSuiteGit{URL: "https://example.com/org/tests", CredentialsSecretRef: credentials},
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*buildcontract.TestRunRequest)
		// want changes the TestRunSpec that the unchanged request gives.
		want func(*api.TestRunSpec)
	}{
		{name: "image by digest"},
		{name: "image by digest and tag", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef = "quay.io/org/disk:v1@" + diskDigest
		}},
		{name: "image by tag, target from its annotations", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.Target = "quay.io/org/disk:v1", ""
		}, want: func(s *api.TestRunSpec) { s.Image.Ref = "quay.io/org/disk@" + tagDigest }},
		{name: "catalog image", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.CatalogImage = "", "pinned"
		}, want: func(s *api.TestRunSpec) { s.Image.Ref = "quay.io/org/catalog@" + diskDigest }},
		{name: "catalog image without a digest", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.CatalogImage = "", "tagged"
		}, want: func(s *api.TestRunSpec) { s.Image.Ref = "quay.io/org/catalog@" + tagDigest }},
		{name: "build, for its own target", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.Target, r.Build = "", "", "mine"
		}, want: func(s *api.TestRunSpec) {
			s.Image.Ref, s.Target = "quay.io/org/built@"+diskDigest, "slow"
			s.Jumpstarter.LeaseDuration = "03:30:00"
		}},
		{name: "build, for another target", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.Build = "", "mine"
		}, want: func(s *api.TestRunSpec) { s.Image.Ref = "quay.io/org/built@" + diskDigest }},
		{name: "selector instead of a target", change: func(r *buildcontract.TestRunRequest) {
			r.Target, r.ExporterSelector, r.FlashCmd, r.LeaseTags = "", "name=mine", "flash it", "team=qa"
		}, want: func(s *api.TestRunSpec) {
			s.Target, s.Jumpstarter.ExporterSelector, s.Jumpstarter.FlashCmd, s.Jumpstarter.LeaseTags = "", "name=mine", "flash it", "team=qa"
		}},
		{name: "suite", change: func(r *buildcontract.TestRunRequest) {
			r.Suite, r.TimeoutMinutes, r.ReleaseLease = suite("my-git"), 90, api.ReleaseLeaseNever
		}, want: func(s *api.TestRunSpec) {
			s.Suite, s.TimeoutMinutes, s.ReleaseLease = suite("my-git"), 90, api.ReleaseLeaseNever
			s.Jumpstarter.LeaseDuration = "04:35:00"
		}},
		{name: "suite with the default limit", change: func(r *buildcontract.TestRunRequest) {
			r.Suite = suite("")
		}, want: func(s *api.TestRunSpec) { s.Suite, s.Jumpstarter.LeaseDuration = suite(""), "04:05:00" }},
		{name: "own lease length", change: func(r *buildcontract.TestRunRequest) {
			r.LeaseDuration = "00:05:00"
		}, want: func(s *api.TestRunSpec) { s.Jumpstarter.LeaseDuration = "00:05:00" }},
		{name: "own lease, target without a board", change: func(r *buildcontract.TestRunRequest) {
			r.LeaseName, r.SkipFlash, r.Target = "lease-1", true, "rpi"
		}, want: func(s *api.TestRunSpec) {
			s.SkipFlash, s.Target = true, "rpi"
			s.Jumpstarter.LeaseName, s.Jumpstarter.LeaseDuration = "lease-1", ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k8s := newFakeClient(testRunsConfig(nil))
			for _, object := range testRunFixtures() {
				if err := k8s.Create(t.Context(), object); err != nil {
					t.Fatal(err)
				}
			}
			response := callTestRuns(newTestRunServer(t, k8s, nil), "alice", http.MethodPost, "", testRunRequest(tc.change))
			if response.Code != http.StatusAccepted {
				t.Fatalf("response: %d %s", response.Code, response.Body)
			}
			want := api.TestRunSpec{
				Image:          api.TestRunImage{Ref: "quay.io/org/disk@" + diskDigest},
				Target:         "ride4",
				Jumpstarter:    api.FlashSpec{ClientConfigSecretRef: "demo-testrun-client", LeaseDuration: "03:05:00"},
				TimeoutMinutes: 60,
			}
			if tc.want != nil {
				tc.want(&want)
			}
			run := &api.TestRun{}
			if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: "demo"}, run); err != nil {
				t.Fatal(err)
			}
			got, _ := json.MarshalIndent(run.Spec, "", " ")
			expected, _ := json.MarshalIndent(want, "", " ")
			if string(got) != string(expected) {
				t.Errorf("spec = %s\nwant %s", got, expected)
			}
			if run.Annotations[labels.RequestedBy] != "alice" {
				t.Errorf("annotations = %v, want alice as the requester", run.Annotations)
			}
			var body buildcontract.TestRun
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Name != "demo" || body.Phase != api.TestRunPending || body.Image != want.Image.Ref || body.Target != want.Target {
				t.Errorf("response = %+v", body)
			}
		})
	}
}

func TestCreateTestRunRejects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*buildcontract.TestRunRequest)
		config  func(*api.OperatorConfigSpec)
		want    int
		wantErr string
	}{
		{name: "feature gate off", config: func(s *api.OperatorConfigSpec) { s.FeatureGates = nil }, want: 400, wantErr: "disabled"},
		{name: "no image", change: func(r *buildcontract.TestRunRequest) { r.ImageRef = "" }, want: 400, wantErr: "exactly one of"},
		{name: "two images", change: func(r *buildcontract.TestRunRequest) { r.Build = "mine" }, want: 400, wantErr: "exactly one of"},
		{name: "not an image reference", change: func(r *buildcontract.TestRunRequest) { r.ImageRef = "oci://quay.io/org/disk" }, want: 400, wantErr: "imageRef"},
		{name: "tag not in the registry", change: func(r *buildcontract.TestRunRequest) { r.ImageRef = "quay.io/org/missing:v1" }, want: 400, wantErr: "manifest unknown"},
		{name: "another user's build", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.Build = "", "theirs" }, want: 403, wantErr: "your own builds"},
		{name: "no such build", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.Build = "", "nope" }, want: 404, wantErr: "not found"},
		{name: "build without artifacts", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.Build = "", "unfinished" }, want: 400, wantErr: "no disk image"},
		{name: "build without a disk", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.Build = "", "container-only" }, want: 400, wantErr: "no disk image"},
		{name: "no such catalog image", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.CatalogImage = "", "nope" }, want: 404, wantErr: "not found"},
		{name: "unavailable catalog image", change: func(r *buildcontract.TestRunRequest) { r.ImageRef, r.CatalogImage = "", "gone" }, want: 400, wantErr: "not Available"},
		{name: "name that is no label", change: func(r *buildcontract.TestRunRequest) { r.Name = "Demo_1" }, want: 400, wantErr: "name"},
		{name: "no Jumpstarter client", change: func(r *buildcontract.TestRunRequest) { r.ClientConfig = "" }, want: 400, wantErr: "clientConfig"},
		{name: "raw Jumpstarter client", change: func(r *buildcontract.TestRunRequest) { r.ClientConfig = jmpConfig }, want: 400, wantErr: "clientConfig"},
		{name: "image that names no target", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.Target = "quay.io/org/unlabelled:v1", ""
		}, want: 400, wantErr: "target or exporterSelector is required"},
		{name: "target without a board", change: func(r *buildcontract.TestRunRequest) { r.Target = "rpi" }, want: 400, wantErr: `target "rpi"`},
		{name: "lease name and length", change: func(r *buildcontract.TestRunRequest) {
			r.LeaseName, r.LeaseDuration = "lease-1", "01:00:00"
		}, want: 400, wantErr: "mutually exclusive"},
		{name: "malformed lease length", change: func(r *buildcontract.TestRunRequest) { r.LeaseDuration = "1h" }, want: 400, wantErr: "HH:MM:SS"},
		{name: "lease shorter than the boot check", change: func(r *buildcontract.TestRunRequest) { r.LeaseDuration = "00:04:59" }, want: 400, wantErr: "00:05:00"},
		{name: "lease shorter than the suite", change: func(r *buildcontract.TestRunRequest) {
			r.LeaseDuration, r.Suite = "01:00:00", &api.TestSuite{Command: []string{"true"}}
		}, want: 400, wantErr: "01:05:00"},
		{name: "abbreviated suite commit", change: func(r *buildcontract.TestRunRequest) {
			r.Suite = &api.TestSuite{Command: []string{"true"}, Git: &api.TestSuiteGit{URL: "https://example.com/org/tests", Revision: "4f2c1d7"}}
		}, want: 400, wantErr: "full commit ID"},
		{name: "another user's Git credentials", change: func(r *buildcontract.TestRunRequest) {
			r.Suite = &api.TestSuite{Command: []string{"true"}, Git: &api.TestSuiteGit{URL: "https://example.com/org/tests", CredentialsSecretRef: "their-git"}}
		}, want: 403, wantErr: "matching the requesting user"},
		{name: "Git credentials for another host", change: func(r *buildcontract.TestRunRequest) {
			r.Suite = &api.TestSuite{Command: []string{"true"}, Git: &api.TestSuiteGit{URL: "https://evil.example.org/tests", CredentialsSecretRef: "my-git"}}
		}, want: 403, wantErr: "not authorized for the repository host"},
		{name: "registry credentials without a password", change: func(r *buildcontract.TestRunRequest) {
			r.RegistryCredentials = &buildcontract.RegistryCredentials{Enabled: true, AuthType: authTypeUsernamePassword, Username: "me"}
		}, want: 400, wantErr: "registry credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k8s := newFakeClient(testRunsConfig(tc.config))
			for _, object := range testRunFixtures() {
				if err := k8s.Create(t.Context(), object); err != nil {
					t.Fatal(err)
				}
			}
			response := callTestRuns(newTestRunServer(t, k8s, nil), "alice", http.MethodPost, "", testRunRequest(tc.change))
			if response.Code != tc.want || !strings.Contains(response.Body.String(), strings.ReplaceAll(tc.wantErr, `"`, `\"`)) {
				t.Fatalf("response: %d %s, want %d with %q", response.Code, response.Body, tc.want, tc.wantErr)
			}
			assertNoTestRuns(t, k8s)
		})
	}
}

func assertNoTestRuns(t *testing.T, k8s client.Client) {
	t.Helper()
	runs, secrets := &api.TestRunList{}, &corev1.SecretList{}
	if err := errors.Join(k8s.List(t.Context(), runs), k8s.List(t.Context(), secrets, client.HasLabels{labels.TestRun})); err != nil {
		t.Fatal(err)
	}
	if len(runs.Items) != 0 || len(secrets.Items) != 0 {
		t.Fatalf("left %d runs and %d Secrets behind", len(runs.Items), len(secrets.Items))
	}
}

func TestCreateTestRunSecrets(t *testing.T) {
	for _, tc := range []struct {
		name               string
		change             func(*buildcontract.TestRunRequest)
		username, password string
	}{
		{name: "public image"},
		{name: "private image", change: func(r *buildcontract.TestRunRequest) {
			r.RegistryCredentials = &buildcontract.RegistryCredentials{Enabled: true, AuthType: authTypeUsernamePassword, Username: "me", Password: "secret"}
		}, username: "me", password: "secret"},
		{name: "build in the internal registry", change: func(r *buildcontract.TestRunRequest) {
			r.ImageRef, r.Build = "", "internal"
		}, username: "serviceaccount", password: "registry-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// It serves tokens for the internal registry from tokens.URL.
			tokens, _ := newRegistryTokenTestServer(t, diskBuild("unused", "alice", "", ""))
			k8s := newFakeClient(testRunsConfig(nil))
			for _, object := range testRunFixtures() {
				if err := k8s.Create(t.Context(), object); err != nil {
					t.Fatal(err)
				}
			}
			server := newTestRunServer(t, k8s, func(deps *apiDependencies) {
				deps.getRESTConfigFromRequest = tokens.deps.getRESTConfigFromRequest
			})
			response := callTestRuns(server, "alice", http.MethodPost, "", testRunRequest(tc.change))
			if response.Code != http.StatusAccepted {
				t.Fatalf("response: %d %s", response.Code, response.Body)
			}
			run := &api.TestRun{}
			if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: "demo"}, run); err != nil {
				t.Fatal(err)
			}
			secret := func(name string) *corev1.Secret {
				t.Helper()
				secret := &corev1.Secret{}
				if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: name}, secret); err != nil {
					t.Fatal(err)
				}
				if len(secret.OwnerReferences) != 1 || secret.OwnerReferences[0].Kind != "TestRun" || secret.OwnerReferences[0].Name != "demo" {
					t.Errorf("Secret %s is owned by %v, want the run", name, secret.OwnerReferences)
				}
				return secret
			}
			if got := string(secret(run.Spec.Jumpstarter.ClientConfigSecretRef).Data["client.yaml"]); got != jmpConfig {
				t.Errorf("client.yaml = %q", got)
			}
			if tc.username == "" {
				if run.Spec.Image.PullSecretRef != "" {
					t.Errorf("pullSecretRef = %q for a public image", run.Spec.Image.PullSecretRef)
				}
				return
			}
			pull := secret(run.Spec.Image.PullSecretRef)
			if string(pull.Data["username"]) != tc.username || string(pull.Data["password"]) != tc.password {
				t.Errorf("pull credentials = %s:%s", pull.Data["username"], pull.Data["password"])
			}
			if strings.Contains(run.Spec.Image.Ref, defaultInternalRegistryURL) {
				t.Errorf("image %s: a board cannot reach the internal registry's Service", run.Spec.Image.Ref)
			}
			if strings.Contains(response.Body.String(), tc.password) {
				t.Error("the response has the registry password")
			}
		})
	}
}

// A run whose Secrets cannot be created would wait for them until it times out,
// so it is withdrawn, also when the client has gone away.
func TestCreateTestRunWithdrawsRunWithoutSecrets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k8s := newSealedTestClientWithFuncs(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				cancel()
				return errors.New("quota exceeded")
			}
			return c.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	}, testRunsConfig(nil))
	server := newTestRunServer(t, k8s, nil)
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Set("requester", "alice")
	body, _ := json.Marshal(testRunRequest(nil))
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/tests", strings.NewReader(string(body))).WithContext(ctx)
	server.createTestRun(c)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "quota exceeded") {
		t.Fatalf("response: %d %s", response.Code, response.Body)
	}
	assertNoTestRuns(t, k8s)
}

func TestCreateTestRunNameTaken(t *testing.T) {
	k8s := newFakeClient(testRunsConfig(nil))
	server := newTestRunServer(t, k8s, nil)
	for _, want := range []int{http.StatusAccepted, http.StatusConflict} {
		if response := callTestRuns(server, "alice", http.MethodPost, "", testRunRequest(nil)); response.Code != want {
			t.Fatalf("response: %d %s, want %d", response.Code, response.Body, want)
		}
	}
	// The first run keeps its Secret.
	secret := &corev1.Secret{}
	if err := k8s.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: "demo-testrun-client"}, secret); err != nil {
		t.Fatal(err)
	}
}

func storedTestRun(name, owner string, change func(*api.TestRun)) *api.TestRun {
	run := &api.TestRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "test-ns", Annotations: map[string]string{labels.RequestedBy: owner}},
		Spec:       api.TestRunSpec{Image: api.TestRunImage{Ref: "quay.io/org/disk@" + diskDigest}, Target: "ride4", ReleaseLease: api.ReleaseLeaseOnSuccess},
	}
	if change != nil {
		change(run)
	}
	return run
}

func TestListTestRuns(t *testing.T) {
	created := func(minute int) metav1.Time {
		return metav1.NewTime(time.Date(2026, 12, 23, 12, minute, 0, 0, time.UTC))
	}
	k8s := newFakeClient(
		storedTestRun("old", "alice", func(r *api.TestRun) { r.CreationTimestamp = created(1) }),
		storedTestRun("new", "alice", func(r *api.TestRun) {
			r.CreationTimestamp, r.Spec.Target = created(3), "slow"
			r.Annotations[labels.ImageBuildName] = "my-build"
		}),
		storedTestRun("theirs", "bob", func(r *api.TestRun) {
			r.CreationTimestamp, r.Spec.Image.Ref = created(2), "quay.io/org/disk@"+tagDigest
		}),
	)
	server := newTestRunServer(t, k8s, nil)
	for query, want := range map[string][]string{
		"":                               {"new", "old"},
		"?all=false":                     {"new", "old"},
		"?all=true":                      {"new", "theirs", "old"},
		"?all=true&limit=1&offset=1":     {"theirs"},
		"?target=slow":                   {"new"},
		"?build=my-build":                {"new"},
		"?digest=" + diskDigest:          {"new", "old"},
		"?digest=" + tagDigest:           {},
		"?all=true&digest=" + tagDigest:  {"theirs"},
		"?target=slow&build=other-build": {},
	} {
		response := callTestRuns(server, "alice", http.MethodGet, query, nil)
		var runs []buildcontract.TestRun
		if err := json.Unmarshal(response.Body.Bytes(), &runs); err != nil || runs == nil {
			t.Fatalf("%q: %d %s: %v", query, response.Code, response.Body, err)
		}
		names := []string{}
		for _, run := range runs {
			names = append(names, run.Name)
		}
		if !slices.Equal(names, want) {
			t.Errorf("%q lists %v, want %v", query, names, want)
		}
	}
	if response := callTestRuns(server, "alice", http.MethodGet, "?all=yes", nil); response.Code != http.StatusBadRequest {
		t.Errorf("all=yes: %d %s", response.Code, response.Body)
	}
}

func TestGetTestRun(t *testing.T) {
	bootMillis, finished := int64(11400), metav1.NewTime(time.Date(2026, 12, 23, 12, 30, 0, 0, time.UTC))
	steps := []api.TestRunStep{{Name: "lease", StartTime: metav1.NewTime(finished.Add(-time.Hour)), CompletionTime: &finished}}
	k8s := newFakeClient(storedTestRun("demo", "bob", func(r *api.TestRun) {
		r.Annotations[labels.ImageBuildName] = "my-build"
		r.Status = api.TestRunStatus{
			Phase: api.TestRunFailed, Message: "the suite exited with 1", TaskRunName: "testrun-1", Exporter: "ride4-07",
			Lease:       &api.TestRunLease{ID: "testrun-1", State: api.TestRunLeaseReleaseFailed, Message: "token expired"},
			Steps:       steps,
			SuiteCommit: "4f2c1d7", Measurements: &api.TestRunMeasurements{BootMillis: &bootMillis}, CompletionTime: &finished,
		}
	}))
	server := newTestRunServer(t, k8s, nil)
	response := callTestRuns(server, "alice", http.MethodGet, "/demo", nil)
	var got buildcontract.TestRun
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || response.Code != http.StatusOK {
		t.Fatalf("%d %s: %v", response.Code, response.Body, err)
	}
	if got.Phase != api.TestRunFailed || got.Message != "the suite exited with 1" || got.RequestedBy != "bob" || got.Build != "my-build" ||
		got.Exporter != "ride4-07" || got.Lease == nil || got.Lease.ID != "testrun-1" || got.Lease.Message != "token expired" ||
		!equality.Semantic.DeepEqual(got.Steps, steps) || got.SuiteCommit != "4f2c1d7" ||
		got.Measurements == nil || *got.Measurements.BootMillis != bootMillis || got.CompletionTime != "2026-12-23T12:30:00Z" {
		t.Errorf("run = %s", response.Body)
	}
	if response := callTestRuns(server, "alice", http.MethodGet, "/nope", nil); response.Code != http.StatusNotFound {
		t.Errorf("missing run: %d %s", response.Code, response.Body)
	}
}

func TestCancelAndDeleteTestRun(t *testing.T) {
	lease := func(state api.TestRunLeaseState) *api.TestRunLease {
		return &api.TestRunLease{ID: "testrun-1", State: state}
	}
	for _, tc := range []struct {
		name                   string
		status                 api.TestRunStatus
		wantCancel, wantDelete int
	}{
		{name: "not started", wantCancel: 200, wantDelete: 409},
		{name: "waiting for a board", status: api.TestRunStatus{Phase: api.TestRunWaitingForBoard, Lease: lease(api.TestRunLeaseHeld)}, wantCancel: 200, wantDelete: 409},
		{name: "running", status: api.TestRunStatus{Phase: api.TestRunTesting, Lease: lease(api.TestRunLeaseHeld)}, wantCancel: 200, wantDelete: 409},
		// Its lease is released with the Jumpstarter client that the run owns.
		{name: "passed, lease not released yet", status: api.TestRunStatus{Phase: api.TestRunPassed, Exporter: "board-1", Lease: lease(api.TestRunLeaseHeld)}, wantCancel: 409, wantDelete: 409},
		{name: "cancelled, lease being released", status: api.TestRunStatus{Phase: api.TestRunCancelled, Lease: lease(api.TestRunLeaseReleasing)}, wantCancel: 409, wantDelete: 409},
		{name: "passed, lease released", status: api.TestRunStatus{Phase: api.TestRunPassed, Exporter: "board-1", Lease: lease(api.TestRunLeaseReleased)}, wantCancel: 409, wantDelete: 200},
		{name: "release failed", status: api.TestRunStatus{Phase: api.TestRunPassed, Exporter: "board-1", Lease: lease(api.TestRunLeaseReleaseFailed)}, wantCancel: 409, wantDelete: 200},
		{name: "failed, board kept", status: api.TestRunStatus{Phase: api.TestRunFailed, Exporter: "board-1", Lease: lease(api.TestRunLeaseHeld)}, wantCancel: 409, wantDelete: 200},
		{name: "on the requester's lease", status: api.TestRunStatus{Phase: api.TestRunPassed}, wantCancel: 409, wantDelete: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k8s := newFakeClient(storedTestRun("demo", "alice", func(r *api.TestRun) { r.Status = tc.status }))
			server := newTestRunServer(t, k8s, nil)
			key := client.ObjectKey{Namespace: "test-ns", Name: "demo"}
			for _, request := range []struct{ method, path string }{{http.MethodPost, "/demo/cancel"}, {http.MethodDelete, "/demo"}} {
				if response := callTestRuns(server, "bob", request.method, request.path, nil); response.Code != http.StatusForbidden {
					t.Errorf("another user's %s: %d %s", request.method, response.Code, response.Body)
				}
			}
			run := &api.TestRun{}
			// Cancelling twice is one cancellation.
			for range 2 {
				if response := callTestRuns(server, "alice", http.MethodPost, "/demo/cancel", nil); response.Code != tc.wantCancel {
					t.Errorf("cancel: %d %s, want %d", response.Code, response.Body, tc.wantCancel)
				}
			}
			if err := k8s.Get(t.Context(), key, run); err != nil {
				t.Fatal(err)
			}
			if got := run.Annotations[terminal.CancellationAnnotation] == labels.ValueTrue; got != (tc.wantCancel == 200) {
				t.Errorf("cancellation requested = %v", got)
			}
			if response := callTestRuns(server, "alice", http.MethodDelete, "/demo", nil); response.Code != tc.wantDelete {
				t.Errorf("delete: %d %s, want %d", response.Code, response.Body, tc.wantDelete)
			}
			if err := k8s.Get(t.Context(), key, run); k8serrors.IsNotFound(err) != (tc.wantDelete == 200) {
				t.Errorf("after the delete: %v", err)
			}
		})
	}
}

func TestStreamTestRunLogs(t *testing.T) {
	pod := func(phase corev1.PodPhase) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "testrun-1-pod", Namespace: "test-ns"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "step-lease"}, {Name: "step-boot"}, {Name: "sidecar"}}},
			Status:     corev1.PodStatus{Phase: phase},
		}
	}
	started := api.TestRunStatus{Phase: api.TestRunTesting, TaskRunName: "testrun-1"}
	for _, tc := range []struct {
		name   string
		status api.TestRunStatus
		pods   []*corev1.Pod // per request for the pod; the last one repeats
		query  string
		want   int
		// wantLogs are in the response in this order.
		wantLogs, notLogs []string
	}{
		{name: "not started", want: 503, wantLogs: []string{"not available yet"}},
		{name: "ended before it started", status: api.TestRunStatus{Phase: api.TestRunCancelled}, want: 404, wantLogs: []string{"no logs"}},
		{name: "snapshot", status: started, pods: []*corev1.Pod{pod(corev1.PodRunning)}, want: 200,
			wantLogs: []string{"lease follow=false", "boot follow=false", "[Log streaming completed]"}, notLogs: []string{"sidecar"}},
		{name: "snapshot before the pod runs", status: started, pods: []*corev1.Pod{pod(corev1.PodPending)}, want: 200, wantLogs: []string{"[No logs available]"}},
		{name: "follow from before the pod exists", status: started, pods: []*corev1.Pod{nil, pod(corev1.PodPending), pod(corev1.PodRunning)}, query: "?follow", want: 200,
			wantLogs: []string{"lease follow=true", "boot follow=true", "[Log streaming completed]"}},
		{name: "follow a finished run whose pod is gone", status: api.TestRunStatus{Phase: api.TestRunPassed, TaskRunName: "testrun-1"},
			pods: []*corev1.Pod{nil}, query: "?follow=true", want: 200, wantLogs: []string{"[No logs available]"}},
		{name: "bad follow", status: started, query: "?follow=maybe", want: 400, wantLogs: []string{"follow must be a boolean"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				const pods = "/api/v1/namespaces/test-ns/pods"
				switch r.URL.Path {
				case pods:
					if got := r.URL.Query().Get("labelSelector"); got != "tekton.dev/taskRun=testrun-1" {
						t.Errorf("pods of %q", got)
					}
					list := corev1.PodList{}
					if pod := tc.pods[min(requests, len(tc.pods)-1)]; pod != nil {
						list.Items = append(list.Items, *pod)
					}
					requests++
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(list)
				case pods + "/testrun-1-pod/log":
					query := r.URL.Query()
					follow := query.Get("follow") == "true"
					_, _ = fmt.Fprintf(w, "%s follow=%v\n", strings.TrimPrefix(query.Get("container"), "step-"), follow)
				default:
					t.Errorf("unexpected request: %s", r.URL)
				}
			}))
			defer cluster.Close()
			k8s := newFakeClient(storedTestRun("demo", "bob", func(r *api.TestRun) { r.Status = tc.status }))
			server := newTestRunServer(t, k8s, func(deps *apiDependencies) {
				deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return &rest.Config{Host: cluster.URL}, nil }
			})
			response := callTestRuns(server, "alice", http.MethodGet, "/demo/logs"+tc.query, nil)
			body := response.Body.String()
			if response.Code != tc.want {
				t.Fatalf("response: %d %s, want %d", response.Code, body, tc.want)
			}
			rest := body
			for _, want := range tc.wantLogs {
				_, after, found := strings.Cut(rest, want)
				if !found {
					t.Fatalf("no %q in order in:\n%s", want, body)
				}
				rest = after
			}
			for _, not := range tc.notLogs {
				if strings.Contains(body, not) {
					t.Errorf("%q in:\n%s", not, body)
				}
			}
		})
	}
}

// caib takes the end marker to mean that it has the whole log.
func TestTestRunLogsCutOffHaveNoEndMarker(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/log") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(corev1.PodList{Items: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{Name: "testrun-1-pod", Namespace: "test-ns"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "step-suite"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}}})
			return
		}
		_, _ = fmt.Fprintln(w, "still running")
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-r.Context().Done()
	}))
	defer cluster.Close()
	k8s := newFakeClient(storedTestRun("demo", "bob", func(r *api.TestRun) {
		r.Status = api.TestRunStatus{Phase: api.TestRunTesting, TaskRunName: "testrun-1"}
	}))
	server := newTestRunServer(t, k8s, func(deps *apiDependencies) {
		deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return &rest.Config{Host: cluster.URL}, nil }
	})
	router := gin.New()
	server.registerTestRunRoutes(router.Group("/v1/tests"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/tests/demo/logs?follow", nil).WithContext(ctx))
	if body := response.Body.String(); !strings.Contains(body, "still running") || strings.Contains(body, buildcontract.LogStreamCompleted) {
		t.Errorf("logs of a run that goes on:\n%s", body)
	}
}

// The controller records a verdict before it starts the release.
func TestTestRunResponseTellsWhetherTheBoardIsKept(t *testing.T) {
	for _, tc := range []struct {
		phase   api.TestRunPhase
		release api.LeaseReleasePolicy
		state   api.TestRunLeaseState
		want    api.TestRunLeaseState
	}{
		{api.TestRunTesting, api.ReleaseLeaseAlways, api.TestRunLeaseHeld, api.TestRunLeaseHeld},
		{api.TestRunPassed, api.ReleaseLeaseOnSuccess, api.TestRunLeaseHeld, api.TestRunLeaseReleasing},
		{api.TestRunFailed, api.ReleaseLeaseOnSuccess, api.TestRunLeaseHeld, api.TestRunLeaseHeld},
		{api.TestRunFailed, api.ReleaseLeaseAlways, api.TestRunLeaseHeld, api.TestRunLeaseReleasing},
		{api.TestRunPassed, api.ReleaseLeaseAlways, api.TestRunLeaseReleased, api.TestRunLeaseReleased},
		{api.TestRunPassed, api.ReleaseLeaseAlways, api.TestRunLeaseReleaseFailed, api.TestRunLeaseReleaseFailed},
	} {
		run := storedTestRun("demo", "bob", func(r *api.TestRun) {
			r.Spec.ReleaseLease = tc.release
			r.Status = api.TestRunStatus{Phase: tc.phase, Exporter: "board-7", Lease: &api.TestRunLease{ID: "lease-1", State: tc.state}}
		})
		if got := testRunResponse(run).Lease; got.State != tc.want || got.ID != "lease-1" {
			t.Errorf("%s run, release %s, lease %s: reported %+v, want %s", tc.phase, tc.release, tc.state, got, tc.want)
		}
		if run.Status.Lease.State != tc.state {
			t.Error("the response changed the run")
		}
	}
}

func TestTestRunRoutesNeedAuthentication(t *testing.T) {
	t.Setenv("BUILD_API_NAMESPACE", "test-ns")
	gin.SetMode(gin.TestMode)
	router := newTestServer(t, nil).createRouter()
	for _, request := range []struct{ method, path string }{
		{http.MethodPost, ""}, {http.MethodGet, ""}, {http.MethodGet, "/demo"},
		{http.MethodGet, "/demo/logs"}, {http.MethodPost, "/demo/cancel"}, {http.MethodDelete, "/demo"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(request.method, "/v1/tests"+request.path, nil))
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s /v1/tests%s: %d", request.method, request.path, response.Code)
		}
	}
}
