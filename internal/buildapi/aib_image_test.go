package buildapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/gin-gonic/gin"
	"github.com/go-logr/logr"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testRequestAIBImage = "quay.io/custom/aib:v1"
	testClusterAIBImage = "quay.io/cluster/aib:v2"
)

// aibImageCases are the request/cluster combinations every create path must
// resolve the same way (#838).
var aibImageCases = []struct {
	name          string
	requested     string
	clusterConfig bool
	want          string
}{
	{name: "unset image takes the OperatorConfig image", clusterConfig: true, want: testClusterAIBImage},
	{name: "explicit image wins over OperatorConfig", requested: testRequestAIBImage, clusterConfig: true, want: testRequestAIBImage},
	{name: "unset image without OperatorConfig takes the built-in default", want: automotivev1alpha1.DefaultAutomotiveImageBuilderImage},
}

func clusterOperatorConfig(namespace string) *automotivev1alpha1.OperatorConfig {
	return &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: namespace},
		Spec: automotivev1alpha1.OperatorConfigSpec{
			Images: &automotivev1alpha1.ImagesConfig{AutomotiveImageBuilder: testClusterAIBImage},
		},
	}
}

// TestCreateBuildStoresResolvedAIBImage checks the ImageBuild the API creates
// carries the resolved image, which the controller passes to the PipelineRun.
func TestCreateBuildStoresResolvedAIBImage(t *testing.T) {
	t.Setenv("BUILD_API_NAMESPACE", "test-ns")
	// Schema validation pulls the AIB image; keep the registry out of the test.
	t.Setenv("CAIB_SKIP_MANIFEST_VALIDATION", "1")

	for _, tc := range aibImageCases {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			if err := clientgoscheme.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			if err := automotivev1alpha1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.clusterConfig {
				builder = builder.WithObjects(clusterOperatorConfig("test-ns"))
			}
			k8s := builder.Build()
			server := newTestServer(t, func(deps *apiDependencies) {
				deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return k8s, nil }
				deps.loadOperatorConfig = loadOperatorConfig
			})

			body, err := json.Marshal(buildcontract.BuildRequest{
				Name: "demo", Manifest: "name: test", Mode: buildcontract.ModeBootc,
				AutomotiveImageBuilder: tc.requested,
				ContainerPush:          "ghcr.io/example/demo:latest",
				RegistryCredentials: &buildcontract.RegistryCredentials{
					Enabled: true, AuthType: authTypeUsernamePassword,
					RegistryURL: "ghcr.io", Username: "demo", Password: "secret",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(string(body)))
			c.Request.Header.Set("Content-Type", "application/json")
			server.createBuild(c)
			if response.Code != http.StatusAccepted {
				t.Fatalf("response = %d %s, want 202", response.Code, response.Body)
			}

			var accepted buildcontract.BuildResponse
			if err := json.Unmarshal(response.Body.Bytes(), &accepted); err != nil {
				t.Fatal(err)
			}
			build := &automotivev1alpha1.ImageBuild{}
			if err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: accepted.Name}, build); err != nil {
				t.Fatal(err)
			}
			if got := build.Spec.GetAIBImage(); got != tc.want {
				t.Errorf("ImageBuild spec.aib.image = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCreateSealedStoresResolvedAIBImage checks the same for sealed jobs.
func TestCreateSealedStoresResolvedAIBImage(t *testing.T) {
	for _, tc := range aibImageCases {
		t.Run(tc.name, func(t *testing.T) {
			var objs []client.Object
			if tc.clusterConfig {
				objs = append(objs, clusterOperatorConfig("test-ns"))
			}
			k8s := newSealedTestClient(t, objs...)
			image := ""
			if tc.requested != "" {
				image = `"aibImage":"` + tc.requested + `",`
			}
			body := `{"name":"reseal-demo","inputRef":"quay.io/example/input:v1",` + image +
				`"outputRef":"` + defaultInternalRegistryURL + `/test-ns/resealed:v1"}`
			response := postSealedRequest(t, k8s, &rest.Config{Host: "http://127.0.0.1:1"}, "test-ns", body)
			if response.Code/100 != 2 {
				t.Fatalf("response = %d %s, want 2xx", response.Code, response.Body)
			}

			job := &automotivev1alpha1.ImageReseal{}
			if err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "reseal-demo"}, job); err != nil {
				t.Fatal(err)
			}
			if job.Spec.AIBImage != tc.want {
				t.Errorf("ImageReseal spec.aibImage = %q, want %q", job.Spec.AIBImage, tc.want)
			}
		})
	}
}

func TestResolveAIBImage(t *testing.T) {
	const (
		requestImage = testRequestAIBImage
		clusterImage = testClusterAIBImage
	)
	configWithImage := &automotivev1alpha1.OperatorConfig{
		Spec: automotivev1alpha1.OperatorConfigSpec{
			Images: &automotivev1alpha1.ImagesConfig{AutomotiveImageBuilder: clusterImage},
		},
	}
	notFound := k8serrors.NewNotFound(schema.GroupResource{Group: "automotive.sdv.cloud.redhat.com", Resource: "operatorconfigs"}, "config")

	tests := []struct {
		name       string
		requested  string
		config     *automotivev1alpha1.OperatorConfig
		loadErr    error
		want       string
		wantErr    bool
		wantLoaded bool
	}{
		{name: "explicit image wins without reading OperatorConfig", requested: requestImage, config: configWithImage, want: requestImage},
		{name: "explicit image is trimmed", requested: "  " + requestImage + " ", want: requestImage},
		{name: "unset image uses OperatorConfig", config: configWithImage, want: clusterImage, wantLoaded: true},
		{name: "OperatorConfig without images uses built-in default", config: &automotivev1alpha1.OperatorConfig{}, want: automotivev1alpha1.DefaultAutomotiveImageBuilderImage, wantLoaded: true},
		{name: "missing OperatorConfig uses built-in default", loadErr: notFound, want: automotivev1alpha1.DefaultAutomotiveImageBuilderImage, wantLoaded: true},
		{name: "unreadable OperatorConfig fails instead of pinning the default", loadErr: errors.New("apiserver unavailable"), wantErr: true, wantLoaded: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			loaded := false
			a := &APIServer{log: logr.Discard()}
			a.deps.loadOperatorConfig = func(context.Context, client.Client, string) (*automotivev1alpha1.OperatorConfig, error) {
				loaded = true
				return tc.config, tc.loadErr
			}

			got, err := a.resolveAIBImage(context.Background(), nil, "ns", tc.requested)
			if (err != nil) != tc.wantErr {
				t.Fatalf("resolveAIBImage() error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("resolveAIBImage() = %q, want %q", got, tc.want)
			}
			if loaded != tc.wantLoaded {
				t.Errorf("OperatorConfig loaded = %v, want %v", loaded, tc.wantLoaded)
			}
		})
	}
}

// An OperatorConfig read failure carries the operator namespace and service
// account name (RBAC errors do); the caller must get a generic message.
func TestCreateBuildHidesOperatorConfigReadError(t *testing.T) {
	t.Setenv("BUILD_API_NAMESPACE", "test-ns")
	t.Setenv("CAIB_SKIP_MANIFEST_VALIDATION", "1")
	const leaked = `operatorconfigs.automotive.sdv.cloud.redhat.com "config" is forbidden: ` +
		`User "system:serviceaccount:secret-ns:ado-build-api" cannot get resource`

	server := newTestServer(t, func(deps *apiDependencies) {
		deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return fake.NewClientBuilder().Build(), nil }
		deps.loadOperatorConfig = func(context.Context, client.Client, string) (*automotivev1alpha1.OperatorConfig, error) {
			return nil, errors.New(leaked)
		}
	})
	body, err := json.Marshal(buildcontract.BuildRequest{Name: "demo", Manifest: "name: test", Mode: buildcontract.ModeBootc})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(string(body)))
	c.Request.Header.Set("Content-Type", "application/json")
	server.createBuild(c)

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("response = %d %s, want 500", response.Code, response.Body)
	}
	for _, secret := range []string{"secret-ns", "ado-build-api", "forbidden"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Errorf("response leaks %q: %s", secret, response.Body)
		}
	}
}
