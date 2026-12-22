package buildapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/gin-gonic/gin"
	imagev1 "github.com/openshift/api/image/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// setupInternalRegistryRefs runs setupInternalRegistryBuild for req as build
// demo-abcde, which sets the refs the build pushes to.
func setupInternalRegistryRefs(t *testing.T, req *buildcontract.BuildRequest) {
	t.Helper()
	k8s := newSealedTestClient(t, &api.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
		Spec:       api.OperatorConfigSpec{OSBuilds: &api.OSBuildsConfig{ClusterRegistryRoute: "registry.example.com"}},
	})
	server := newTestServer(t, func(deps *apiDependencies) {
		deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return &rest.Config{}, nil }
		deps.loadOperatorConfig = func(context.Context, client.Client, string) (*api.OperatorConfig, error) {
			return nil, k8serrors.NewNotFound(api.GroupVersion.WithResource("operatorconfigs").GroupResource(), "config")
		}
		deps.createInternalRegistrySecret = func(context.Context, *rest.Config, string, string, int64) (string, error) {
			return "demo-push-auth", nil
		}
	})
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/builds", nil)
	c.Set("requester", "alice")
	req.Name, req.UseInternalRegistry = "demo-abcde", true
	if _, err := server.setupInternalRegistryBuild(t.Context(), c, k8s, "test-ns", req); err != nil {
		t.Fatalf("rejected: %v %d %s", err, response.Code, response.Body)
	}
}

// Builds that share a stream (--image-name) must not overwrite each other's
// tags, and a bootc build's disk must not land on its container's tag.
func TestInternalRegistryRefs(t *testing.T) {
	const stream = defaultInternalRegistryURL + "/test-ns/"
	bootc, pkg, disk := buildcontract.ModeBootc, buildcontract.ModePackage, buildcontract.ModeDisk
	for _, tc := range []struct {
		name            string
		req             buildcontract.BuildRequest
		container, disk string
	}{
		{
			name:      "bootc, own stream",
			req:       buildcontract.BuildRequest{Mode: bootc},
			container: stream + "demo-abcde:bootc",
		},
		{
			name:      "bootc and disk, own stream",
			req:       buildcontract.BuildRequest{Mode: bootc, BuildDiskImage: true},
			container: stream + "demo-abcde:bootc", disk: stream + "demo-abcde:disk",
		},
		{
			name:      "flash implies a disk",
			req:       buildcontract.BuildRequest{Mode: bootc, FlashEnabled: true},
			container: stream + "demo-abcde:bootc", disk: stream + "demo-abcde:disk",
		},
		{
			name:      "bootc and disk, shared stream",
			req:       buildcontract.BuildRequest{Mode: bootc, BuildDiskImage: true, InternalRegistryImageName: "my-os"},
			container: stream + "my-os:demo-abcde", disk: stream + "my-os:demo-abcde-disk",
		},
		{
			name: "bootc and disk, explicit tag",
			req: buildcontract.BuildRequest{
				Mode: bootc, BuildDiskImage: true, InternalRegistryImageName: "my-os", InternalRegistryTag: "v1",
			},
			container: stream + "my-os:v1", disk: stream + "my-os:v1-disk",
		},
		{
			name: "external container, internal disk",
			req: buildcontract.BuildRequest{
				Mode: bootc, BuildDiskImage: true, ContainerPush: "quay.io/org/os:v1", InternalRegistryTag: "v1",
			},
			container: "quay.io/org/os:v1", disk: stream + "demo-abcde:v1-disk",
		},
		{name: "package, own stream", req: buildcontract.BuildRequest{Mode: pkg}, disk: stream + "demo-abcde:disk"},
		{
			name: "disk, shared stream",
			req:  buildcontract.BuildRequest{Mode: disk, InternalRegistryImageName: "my-os"},
			disk: stream + "my-os:demo-abcde",
		},
		{
			name: "disk, explicit tag",
			req:  buildcontract.BuildRequest{Mode: disk, InternalRegistryTag: "v1"},
			disk: stream + "demo-abcde:v1",
		},
		{
			name: "bootc lockfile, own stream",
			req:  buildcontract.BuildRequest{Mode: bootc, ResolveOnly: true},
			disk: stream + "demo-abcde:disk",
		},
		{
			name: "bootc lockfile, shared stream",
			req:  buildcontract.BuildRequest{Mode: bootc, ResolveOnly: true, InternalRegistryImageName: "my-os"},
			disk: stream + "my-os:demo-abcde",
		},
		{
			// Not v1-disk, where a bootc build tagged v1 pushes its disk.
			name: "bootc lockfile, explicit tag",
			req:  buildcontract.BuildRequest{Mode: bootc, ResolveOnly: true, InternalRegistryTag: "v1"},
			disk: stream + "demo-abcde:v1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			setupInternalRegistryRefs(t, &req)
			if req.ContainerPush != tc.container || req.ExportOCI != tc.disk {
				t.Errorf("container, disk = %q, %q; want %q, %q", req.ContainerPush, req.ExportOCI, tc.container, tc.disk)
			}
		})
	}
}

// Creating a build creates the workspace it names, so a request that can't push
// where it asks to must be rejected before that.
func TestInternalRegistryRequestRejectedBeforeWorkspace(t *testing.T) {
	// Schema validation pulls the AIB image; keep the registry out of the test.
	t.Setenv("CAIB_SKIP_MANIFEST_VALIDATION", "1")
	for _, tc := range []struct {
		name, tag, exportOCI string
		want                 int
	}{
		{name: "no tag", want: http.StatusAccepted},
		{name: "valid tag", tag: "_v1.2-RC", want: http.StatusAccepted},
		{name: "longest tag that fits the disk suffix", tag: strings.Repeat("a", 123), want: http.StatusAccepted},
		{name: "disk suffix past 128 characters", tag: strings.Repeat("a", 124), want: http.StatusBadRequest},
		{name: "space", tag: "my tag", want: http.StatusBadRequest},
		{name: "second tag", tag: "v1:v2", want: http.StatusBadRequest},
		{name: "digest", tag: "v1@sha256", want: http.StatusBadRequest},
		{name: "leading dash", tag: "-v1", want: http.StatusBadRequest},
		{name: "trailing newline", tag: "v1\n", want: http.StatusBadRequest},
		{name: "exportOci as well", exportOCI: "quay.io/org/os:disk", want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, api.AddToScheme, imagev1.Install} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&api.OperatorConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
				Spec:       api.OperatorConfigSpec{OSBuilds: &api.OSBuildsConfig{ClusterRegistryRoute: "registry.example.com"}},
			}).Build()
			server := newTestServer(t, func(deps *apiDependencies) {
				deps.getClientFromRequest = func(*gin.Context) (client.Client, error) { return k8s, nil }
				deps.getRESTConfigFromRequest = func(*gin.Context) (*rest.Config, error) { return &rest.Config{}, nil }
				deps.loadOperatorConfig = func(context.Context, client.Client, string) (*api.OperatorConfig, error) {
					return nil, k8serrors.NewNotFound(api.GroupVersion.WithResource("operatorconfigs").GroupResource(), "config")
				}
				deps.createInternalRegistrySecret = func(context.Context, *rest.Config, string, string, int64) (string, error) {
					return "demo-push-auth", nil
				}
			})
			body, err := json.Marshal(buildcontract.BuildRequest{
				Name: "demo", Manifest: "name: test", Mode: buildcontract.ModeBootc, BuildDiskImage: true,
				Workspace: "dev", UseInternalRegistry: true, InternalRegistryTag: tc.tag, ExportOCI: tc.exportOCI,
			})
			if err != nil {
				t.Fatal(err)
			}
			response := postAs(t, "alice", "/v1/builds", string(body), server.createBuild)
			if response.Code != tc.want {
				t.Errorf("response: %d %s, want %d", response.Code, response.Body, tc.want)
			}

			workspaces, claims := &api.WorkspaceList{}, &corev1.PersistentVolumeClaimList{}
			if err := k8s.List(t.Context(), workspaces); err != nil {
				t.Fatal(err)
			}
			if err := k8s.List(t.Context(), claims); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.want == http.StatusAccepted {
				want = 1
			}
			if len(workspaces.Items) != want || len(claims.Items) != want {
				t.Errorf("%d workspaces and %d build caches, want %d of each", len(workspaces.Items), len(claims.Items), want)
			}
		})
	}
}
