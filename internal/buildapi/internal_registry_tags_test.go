package buildapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/gin-gonic/gin"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// setupInternalRegistryRefs runs setupInternalRegistryBuild for req as build
// demo-abcde and returns the HTTP status it rejected the request with, or 0.
func setupInternalRegistryRefs(t *testing.T, req *buildcontract.BuildRequest) int {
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
		return response.Code
	}
	return 0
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
			if code := setupInternalRegistryRefs(t, &req); code != 0 {
				t.Fatalf("rejected with %d", code)
			}
			if req.ContainerPush != tc.container || req.ExportOCI != tc.disk {
				t.Errorf("container, disk = %q, %q; want %q, %q", req.ContainerPush, req.ExportOCI, tc.container, tc.disk)
			}
		})
	}
}

// The tags become part of image references, so they must be valid OCI tags,
// including the disk's "-disk" suffix.
func TestInternalRegistryRejectsInvalidTags(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  buildcontract.BuildRequest
	}{
		{name: "space", req: buildcontract.BuildRequest{Mode: buildcontract.ModeBootc, InternalRegistryTag: "my tag"}},
		{
			name: "disk suffix past 128 characters",
			req: buildcontract.BuildRequest{
				Mode: buildcontract.ModeBootc, BuildDiskImage: true, InternalRegistryTag: strings.Repeat("a", 125),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			if code := setupInternalRegistryRefs(t, &req); code != http.StatusBadRequest {
				t.Fatalf("status %d, want %d (container %q, disk %q)", code, http.StatusBadRequest, req.ContainerPush, req.ExportOCI)
			}
		})
	}
}
