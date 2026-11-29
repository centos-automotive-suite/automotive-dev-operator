package buildapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// TestCreateBuildPushRequiresCredentials checks that a push the ImageBuild
// admission rules would reject for missing credentials is rejected with 400,
// before anything is created, instead of a 500 at create (#851).
func TestCreateBuildPushRequiresCredentials(t *testing.T) {
	t.Setenv("BUILD_API_NAMESPACE", "test-ns")
	// Schema validation pulls the AIB image; keep the registry out of the test.
	t.Setenv("CAIB_SKIP_MANIFEST_VALIDATION", "1")
	creds := &buildcontract.RegistryCredentials{
		Enabled: true, AuthType: authTypeUsernamePassword,
		RegistryURL: "ghcr.io", Username: "demo", Password: "secret",
	}
	disabled := *creds
	disabled.Enabled = false

	const container, disk = "ghcr.io/example/demo:latest", "ghcr.io/example/demo:disk"
	for _, tc := range []struct {
		name string
		req  buildcontract.BuildRequest
		// missing is the destination named in the rejection; "" means accepted.
		missing string
	}{
		{name: "container push without credentials", req: buildcontract.BuildRequest{ContainerPush: container}, missing: container},
		{name: "disk push without credentials", req: buildcontract.BuildRequest{ExportOCI: disk, BuildDiskImage: true}, missing: disk},
		{name: "push repository without credentials", req: buildcontract.BuildRequest{PushRepository: container}, missing: container},
		{name: "container push with disabled credentials", req: buildcontract.BuildRequest{ContainerPush: container, RegistryCredentials: &disabled}, missing: container},
		{name: "container push with credentials", req: buildcontract.BuildRequest{ContainerPush: container, RegistryCredentials: creds}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			if err := clientgoscheme.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			if err := automotivev1alpha1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			k8s := fake.NewClientBuilder().WithScheme(scheme).Build()
			server := newTestServer(t, func(deps *apiDependencies) {
				deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return k8s, nil }
				deps.loadOperatorConfig = func(context.Context, client.Client, string) (*automotivev1alpha1.OperatorConfig, error) {
					return nil, k8serrors.NewNotFound(schema.GroupResource{}, "config")
				}
			})

			req := tc.req
			req.Name, req.Manifest, req.Mode = "demo", "name: test", buildcontract.ModeBootc
			body, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(response)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(string(body)))
			c.Request.Header.Set("Content-Type", "application/json")
			server.createBuild(c)

			builds := &automotivev1alpha1.ImageBuildList{}
			secrets := &corev1.SecretList{}
			if err := k8s.List(t.Context(), builds); err != nil {
				t.Fatal(err)
			}
			if err := k8s.List(t.Context(), secrets); err != nil {
				t.Fatal(err)
			}

			if tc.missing != "" {
				want := "registry credentials are required to push to " + tc.missing
				if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), want) {
					t.Fatalf("response = %d %s, want 400 %q", response.Code, response.Body, want)
				}
				if len(builds.Items) != 0 || len(secrets.Items) != 0 {
					t.Fatalf("rejected request created %d ImageBuilds and %d Secrets", len(builds.Items), len(secrets.Items))
				}
				return
			}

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
			// The container push reads spec.secretRef; only a disk push needs
			// the separate push Secret.
			if build.Spec.PushSecretRef != "" {
				t.Fatalf("container-only build got pushSecretRef %q", build.Spec.PushSecretRef)
			}
			secret := &corev1.Secret{}
			if err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: build.Spec.SecretRef}, secret); err != nil {
				t.Fatalf("secretRef %q: %v", build.Spec.SecretRef, err)
			}
			if string(secret.Data["REGISTRY_USERNAME"]) != creds.Username || string(secret.Data["REGISTRY_PASSWORD"]) != creds.Password {
				t.Fatalf("secretRef %q does not hold the request's credentials", build.Spec.SecretRef)
			}
		})
	}
}
