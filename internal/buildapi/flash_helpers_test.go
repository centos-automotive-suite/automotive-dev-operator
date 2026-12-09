package buildapi

import (
	"context"
	"fmt"
	"net/http"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/containers/image/v5/types"
	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("resolveTargetFromImage", func() {
	var originalFn func(context.Context, string, *types.SystemContext) (map[string]string, error)

	BeforeEach(func() {
		originalFn = readImageAnnotationsFn
	})

	AfterEach(func() {
		readImageAnnotationsFn = originalFn
	})

	It("should return target from image annotations", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return map[string]string{
				oci.Get().AnnotationKey("target"): "j784s4evm",
			}, nil
		}
		Expect(resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)).To(Equal("j784s4evm"))
	})

	It("should return empty when annotation is missing", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return map[string]string{}, nil
		}
		Expect(resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)).To(BeEmpty())
	})

	It("should return empty on error", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return nil, fmt.Errorf("connection refused")
		}
		Expect(resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)).To(BeEmpty())
	})

	It("should pass credentials as SystemContext", func() {
		var receivedSysCtx *types.SystemContext
		readImageAnnotationsFn = func(_ context.Context, _ string, sysCtx *types.SystemContext) (map[string]string, error) {
			receivedSysCtx = sysCtx
			return map[string]string{}, nil
		}
		creds := &buildcontract.RegistryCredentials{
			Enabled:  true,
			AuthType: authTypeUsernamePassword,
			Username: "user",
			Password: "pass",
		}
		resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", creds)
		Expect(receivedSysCtx).NotTo(BeNil())
		Expect(receivedSysCtx.DockerAuthConfig).NotTo(BeNil())
		Expect(receivedSysCtx.DockerAuthConfig.Username).To(Equal("user"))
		Expect(receivedSysCtx.DockerAuthConfig.Password).To(Equal("pass"))
	})

	It("should respect context cancellation", func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		readImageAnnotationsFn = func(c context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return nil, c.Err()
		}
		Expect(resolveTargetFromImage(ctx, "quay.io/test/image:v1", nil)).To(BeEmpty())
	})
})

var _ = Describe("resolveFlashTargetConfig", func() {
	config := &automotivev1alpha1.OperatorConfig{Spec: automotivev1alpha1.OperatorConfigSpec{
		Jumpstarter: &automotivev1alpha1.JumpstarterConfig{TargetMappings: map[string]automotivev1alpha1.JumpstarterTargetMapping{
			"board": {Selector: "model=board", FlashCmd: "j storage flash"},
		}},
	}}

	It("uses the target mapping selector and command", func() {
		selector, cmd := resolveFlashTargetConfig(buildcontract.FlashRequest{Target: "board"}, config)
		Expect(selector).To(Equal("model=board"))
		Expect(cmd).To(Equal("j storage flash"))
	})

	It("keeps the mapping command but not its selector for a named exporter", func() {
		selector, cmd := resolveFlashTargetConfig(buildcontract.FlashRequest{Target: "board", ExporterName: "rpi-5"}, config)
		Expect(selector).To(BeEmpty())
		Expect(cmd).To(Equal("j storage flash"))
	})

	It("returns no target configuration without a mapping", func() {
		selector, cmd := resolveFlashTargetConfig(buildcontract.FlashRequest{Target: "other", ExporterName: "rpi-5"}, config)
		Expect(selector).To(BeEmpty())
		Expect(cmd).To(BeEmpty())
	})
})

var _ = Describe("flashTargetDirect", func() {
	It("treats an exporter name as a direct target", func() {
		Expect(flashTargetDirect(buildcontract.FlashRequest{ExporterName: "rpi-5"})).To(BeTrue())
	})
	It("treats an exporter selector as a direct target", func() {
		Expect(flashTargetDirect(buildcontract.FlashRequest{ExporterSelector: "board=rpi"})).To(BeTrue())
	})
	It("needs target detection otherwise", func() {
		Expect(flashTargetDirect(buildcontract.FlashRequest{})).To(BeFalse())
	})
})

var _ = Describe("buildJumpstarterInfo", func() {
	It("reports the named exporter without the target mapping selector", func() {
		scheme := runtime.NewScheme()
		Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
		config := &automotivev1alpha1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
			Spec: automotivev1alpha1.OperatorConfigSpec{
				Jumpstarter: &automotivev1alpha1.JumpstarterConfig{TargetMappings: map[string]automotivev1alpha1.JumpstarterTargetMapping{
					"board": {Selector: "model=board", FlashCmd: "j storage flash {image_uri}"},
				}},
			},
			Status: automotivev1alpha1.OperatorConfigStatus{JumpstarterAvailable: true},
		}
		build := &automotivev1alpha1.ImageBuild{
			Spec: automotivev1alpha1.ImageBuildSpec{
				AIB:   &automotivev1alpha1.AIBSpec{Target: "board"},
				Flash: &automotivev1alpha1.FlashSpec{ClientConfigSecretRef: "client", ExporterName: "rpi-5"},
			},
			Status: automotivev1alpha1.ImageBuildStatus{LeaseID: "lease-1"},
		}
		info := buildJumpstarterInfo(
			context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(config).Build(),
			"test-ns", build, "registry.example/disk:1", "")
		Expect(info).NotTo(BeNil())
		Expect(info.ExporterName).To(Equal("rpi-5"))
		Expect(info.ExporterSelector).To(BeEmpty())
		Expect(info.LeaseID).To(Equal("lease-1"))
		Expect(info.FlashCmd).To(Equal("j storage flash registry.example/disk:1"))
	})

	It("keeps the build's flash fields when no OperatorConfig spec is set", func() {
		scheme := runtime.NewScheme()
		Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
		config := &automotivev1alpha1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: "test-ns"},
			Status:     automotivev1alpha1.OperatorConfigStatus{JumpstarterAvailable: true},
		}
		build := &automotivev1alpha1.ImageBuild{
			Spec: automotivev1alpha1.ImageBuildSpec{
				AIB: &automotivev1alpha1.AIBSpec{Target: "board"},
				Flash: &automotivev1alpha1.FlashSpec{
					ClientConfigSecretRef: "client",
					ExporterName:          "rpi-5",
					FlashCmd:              "j storage flash {image_uri}",
				},
			},
		}
		info := buildJumpstarterInfo(
			context.Background(), fake.NewClientBuilder().WithScheme(scheme).WithObjects(config).Build(),
			"test-ns", build, "registry.example/disk:1", "")
		Expect(info).NotTo(BeNil())
		Expect(info.ExporterName).To(Equal("rpi-5"))
		Expect(info.FlashCmd).To(Equal("j storage flash registry.example/disk:1"))
	})
})

var _ = Describe("resolveFlashImageFromCatalog", func() {
	newCatalogClient := func(objs ...ctrlclient.Object) ctrlclient.Client {
		scheme := runtime.NewScheme()
		Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
		return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	}

	It("pins spec digest for an Available catalog image", func() {
		img := &automotivev1alpha1.CatalogImage{
			ObjectMeta: metav1.ObjectMeta{Name: "qa-ebbr", Namespace: "test-ns"},
			Spec: automotivev1alpha1.CatalogImageSpec{
				RegistryURL: "quay.io/bzlotnik/qa:disk-ebbr",
				Digest:      "sha256:abc123",
			},
			Status: automotivev1alpha1.CatalogImageStatus{
				Phase: automotivev1alpha1.CatalogImagePhaseAvailable,
			},
		}
		ref, httpErr := resolveFlashImageFromCatalog(context.Background(), newCatalogClient(img), "test-ns", "qa-ebbr")
		Expect(httpErr).To(BeNil())
		Expect(ref).To(Equal("quay.io/bzlotnik/qa:disk-ebbr@sha256:abc123"))
	})

	It("falls back to resolved digest from registry metadata", func() {
		img := &automotivev1alpha1.CatalogImage{
			ObjectMeta: metav1.ObjectMeta{Name: "qa-ebbr", Namespace: "test-ns"},
			Spec:       automotivev1alpha1.CatalogImageSpec{RegistryURL: "quay.io/bzlotnik/qa:disk-ebbr"},
			Status: automotivev1alpha1.CatalogImageStatus{
				Phase:            automotivev1alpha1.CatalogImagePhaseAvailable,
				RegistryMetadata: &automotivev1alpha1.RegistryMetadata{ResolvedDigest: "sha256:from-status"},
			},
		}
		ref, httpErr := resolveFlashImageFromCatalog(context.Background(), newCatalogClient(img), "test-ns", "qa-ebbr")
		Expect(httpErr).To(BeNil())
		Expect(ref).To(Equal("quay.io/bzlotnik/qa:disk-ebbr@sha256:from-status"))
	})

	It("returns 404 when the catalog image is missing", func() {
		_, httpErr := resolveFlashImageFromCatalog(context.Background(), newCatalogClient(), "test-ns", "missing")
		Expect(httpErr).NotTo(BeNil())
		Expect(httpErr.code).To(Equal(http.StatusNotFound))
	})

	It("rejects catalog images that are not Available", func() {
		img := &automotivev1alpha1.CatalogImage{
			ObjectMeta: metav1.ObjectMeta{Name: "qa-ebbr", Namespace: "test-ns"},
			Spec:       automotivev1alpha1.CatalogImageSpec{RegistryURL: "quay.io/bzlotnik/qa:disk-ebbr"},
			Status:     automotivev1alpha1.CatalogImageStatus{Phase: automotivev1alpha1.CatalogImagePhaseFailed},
		}
		_, httpErr := resolveFlashImageFromCatalog(context.Background(), newCatalogClient(img), "test-ns", "qa-ebbr")
		Expect(httpErr).NotTo(BeNil())
		Expect(httpErr.code).To(Equal(http.StatusBadRequest))
		Expect(httpErr.message).To(ContainSubstring("not Available"))
	})
})
