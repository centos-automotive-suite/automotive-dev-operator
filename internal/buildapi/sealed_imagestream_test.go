package buildapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/gin-gonic/gin"
	imagev1 "github.com/openshift/api/image/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The output ImageStream is left to the imagereseal controller, which claims it
// for the job once the job starts; the API only checks ownership up front.
func TestCreateSealedLeavesOutputStreamToController(t *testing.T) {
	k8s := newSealedTestClient(t)
	if response := postSealed(t, k8s); response.Code/100 != 2 {
		t.Fatalf("response: %d %s", response.Code, response.Body)
	}
	if err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "reseal-demo"}, &api.ImageReseal{}); err != nil {
		t.Fatalf("job not created: %v", err)
	}
	err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "resealed"}, &imagev1.ImageStream{})
	if !k8serrors.IsNotFound(err) {
		t.Fatalf("API created the output ImageStream; claiming it is the controller's job: %v", err)
	}
}

// A request whose job name is taken is rejected, not queued behind it.
func TestCreateSealedDuplicateNameConflicts(t *testing.T) {
	existing := &api.ImageReseal{ObjectMeta: metav1.ObjectMeta{Name: "reseal-demo", Namespace: "test-ns"}}
	k8s := newSealedTestClient(t, existing)
	if response := postSealed(t, k8s); response.Code != http.StatusConflict {
		t.Fatalf("response: %d %s, want 409", response.Code, response.Body)
	}
}

func newSealedTestClient(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := imagev1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// newSealedTestClientWithFuncs is newSealedTestClient with interceptors, for
// tests that make a client call fail.
func newSealedTestClientWithFuncs(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := imagev1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
}

// A create that reports an error but landed (e.g. a timed-out request the API
// server still processed) must be withdrawn, so the client can retry the name.
func TestCreateSealedCreateErrorWithdrawsLandedJob(t *testing.T) {
	k8s := newSealedTestClientWithFuncs(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*api.ImageReseal); ok {
				if err := c.Create(ctx, obj, opts...); err != nil {
					return err
				}
				return errors.New("connection reset after create")
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	if response := postSealed(t, k8s); response.Code != http.StatusInternalServerError {
		t.Fatalf("response: %d %s, want 500", response.Code, response.Body)
	}
	err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "reseal-demo"}, &api.ImageReseal{})
	if !k8serrors.IsNotFound(err) {
		t.Fatalf("landed ImageReseal was kept after the failed create: %v", err)
	}
}

// A job another request landed under the name is not the failed create's to
// withdraw, even when the create reports a generic error. The other request
// may have the same requester and inputRef, so the marker decides.
func TestCreateSealedCreateErrorLeavesForeignJob(t *testing.T) {
	foreign := &api.ImageReseal{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "reseal-demo",
			Namespace: "test-ns",
			Annotations: map[string]string{
				labels.RequestedBy:      "user",
				sealedRequestAnnotation: "an-earlier-request",
			},
		},
		Spec: api.ImageResealSpec{InputRef: "quay.io/example/input:v1"},
	}
	k8s := newSealedTestClientWithFuncs(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*api.ImageReseal); ok {
				return errors.New("connection reset before create")
			}
			return c.Create(ctx, obj, opts...)
		},
	}, foreign)
	if response := postSealed(t, k8s); response.Code != http.StatusInternalServerError {
		t.Fatalf("response: %d %s, want 500", response.Code, response.Body)
	}
	if err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "reseal-demo"}, &api.ImageReseal{}); err != nil {
		t.Fatalf("another request's job was withdrawn by a failed create: %v", err)
	}
}

// postSealed submits a reseal to the internal registry; it carries no registry
// or key material, so the handler makes no clientset calls.
func postSealed(t *testing.T, k8s client.Client) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"name":"reseal-demo","inputRef":"quay.io/example/input:v1",` +
		`"outputRef":"` + defaultInternalRegistryURL + `/test-ns/resealed:v1"}`
	return postSealedRequest(t, k8s, &rest.Config{Host: "http://127.0.0.1:1"}, "test-ns", body)
}

func postSealedRequest(t *testing.T, k8s client.Client, cfg *rest.Config, namespace, body string) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("BUILD_API_NAMESPACE", namespace)
	server := newTestServer(t, func(deps *apiDependencies) {
		deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return k8s, nil }
		deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return cfg, nil }
		// Requests without aibImage read OperatorConfig for it.
		deps.loadOperatorConfig = loadOperatorConfig
	})
	response := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(response)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/v1/reseals", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Set("requester", "user")
	server.createSealed(ctx, buildcontract.SealedOperation("reseal"))
	return response
}

// A failure after the job was created is reported for what it is: a taken
// Secret name is named, since the job itself was withdrawn and a GET on it
// finds nothing.
func TestSealedCreateErrorStatus(t *testing.T) {
	secretErr := &sealedSecretTakenError{name: "job-registry-auth", err: k8serrors.NewAlreadyExists(
		corev1.Resource("secrets"), "job-registry-auth")}
	if status, message := sealedCreateErrorStatus(secretErr, "job"); status != http.StatusConflict ||
		!strings.Contains(message, "job-registry-auth") {
		t.Errorf("taken Secret = %d %q, want 409 naming the Secret", status, message)
	}

	jobErr := k8serrors.NewAlreadyExists(
		schema.GroupResource{Group: "automotive.sdv.cloud.redhat.com", Resource: "imagereseals"}, "job")
	if status, message := sealedCreateErrorStatus(jobErr, "job"); status != http.StatusConflict ||
		!strings.Contains(message, "job") {
		t.Errorf("taken job = %d %q, want the job conflict", status, message)
	}

	if status, _ := sealedCreateErrorStatus(errors.New("boom"), "job"); status != http.StatusInternalServerError {
		t.Errorf("generic error status = %d, want 500", status)
	}
}
