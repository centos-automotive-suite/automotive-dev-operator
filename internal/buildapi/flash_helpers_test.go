package buildapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"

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
		target, err := resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(target).To(Equal("j784s4evm"))
	})

	It("should return empty when annotation is missing", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return map[string]string{}, nil
		}
		target, err := resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(target).To(BeEmpty())
	})

	It("should return the read error", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return nil, fmt.Errorf("connection refused")
		}
		target, err := resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", nil)
		Expect(err).To(MatchError("connection refused"))
		Expect(target).To(BeEmpty())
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
		_, err := resolveTargetFromImage(context.Background(), "quay.io/test/image:v1", creds)
		Expect(err).NotTo(HaveOccurred())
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
		target, err := resolveTargetFromImage(ctx, "quay.io/test/image:v1", nil)
		Expect(err).To(HaveOccurred())
		Expect(target).To(BeEmpty())
	})
})

var _ = Describe("autoDetectFlashTarget", func() {
	var originalFn func(context.Context, string, *types.SystemContext) (map[string]string, error)

	BeforeEach(func() {
		originalFn = readImageAnnotationsFn
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return map[string]string{oci.Get().AnnotationKey("target"): "j784s4evm"}, nil
		}
	})

	AfterEach(func() {
		readImageAnnotationsFn = originalFn
	})

	// The target's mapping supplies the flash command and the board-type
	// selector, so a named or selected exporter still needs the target.
	DescribeTable("detects the target from the image",
		func(exporterName, exporterSelector string) {
			server := newTestServer(GinkgoT(), nil)
			req := buildcontract.FlashRequest{
				ImageRef: "quay.io/test/image:v1", ExporterName: exporterName, ExporterSelector: exporterSelector,
			}
			Expect(server.autoDetectFlashTarget(context.Background(), &req)).To(Succeed())
			Expect(req.Target).To(Equal("j784s4evm"))
		},
		Entry("with no exporter", "", ""),
		Entry("with an exporter name", "rpi-5", ""),
		Entry("with an exporter selector", "", "board=rpi"),
		Entry("with both", "rpi-5", "board=rpi"),
	)

	It("keeps an explicit target", func() {
		server := newTestServer(GinkgoT(), nil)
		req := buildcontract.FlashRequest{ImageRef: "quay.io/test/image:v1", Target: "explicit"}
		Expect(server.autoDetectFlashTarget(context.Background(), &req)).To(Succeed())
		Expect(req.Target).To(Equal("explicit"))
	})

	It("leaves the target empty when the image does not name one", func() {
		readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
			return map[string]string{}, nil
		}
		server := newTestServer(GinkgoT(), nil)
		req := buildcontract.FlashRequest{ImageRef: "quay.io/test/image:v1", ExporterName: "rpi-5"}
		Expect(server.autoDetectFlashTarget(context.Background(), &req)).To(Succeed())
		Expect(req.Target).To(BeEmpty())
	})

	// An explicit selector already picks the device and keeps the generic
	// flash command, so an unreadable manifest must not reject the flash.
	DescribeTable("an unreadable manifest",
		func(exporterName, exporterSelector string, wantErr bool) {
			readImageAnnotationsFn = func(_ context.Context, _ string, _ *types.SystemContext) (map[string]string, error) {
				return nil, fmt.Errorf("connection refused")
			}
			server := newTestServer(GinkgoT(), nil)
			req := buildcontract.FlashRequest{
				ImageRef: "quay.io/test/image:v1", ExporterName: exporterName, ExporterSelector: exporterSelector,
			}
			err := server.autoDetectFlashTarget(context.Background(), &req)
			if wantErr {
				Expect(err).To(MatchError(ContainSubstring("connection refused")))
			} else {
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(req.Target).To(BeEmpty())
		},
		Entry("is ignored with an exporter selector", "", "board=rpi", false),
		Entry("is ignored with a selector and a name", "rpi-5", "board=rpi", false),
		Entry("fails a named exporter without a selector", "rpi-5", "", true),
		Entry("fails a request with no exporter", "", "", true),
	)
})

var _ = Describe("normalizeFlashExporterName", func() {
	DescribeTable("exporter names",
		func(in, want string, valid bool) {
			name := in
			err := normalizeFlashExporterName(&name)
			if valid {
				Expect(err).NotTo(HaveOccurred())
				Expect(name).To(Equal(want))
			} else {
				Expect(err).To(HaveOccurred())
			}
		},
		Entry("empty is allowed", "", "", true),
		Entry("simple name", "rpi-5", "rpi-5", true),
		Entry("is trimmed", "  rpi-5\t", "rpi-5", true),
		Entry("subdomain with dots", "lab-1.rpi-5", "lab-1.rpi-5", true),
		Entry("uppercase", "RPI-5", "", false),
		Entry("underscore", "rpi_5", "", false),
		Entry("inner space", "rpi 5", "", false),
		Entry("leading dash", "-rpi", "", false),
		Entry("shell metacharacters", "rpi;reboot", "", false),
		Entry("too long", strings.Repeat("a", 254), "", false),
	)
})

var _ = Describe("buildJumpstarterInfo", func() {
	It("reports the named exporter next to the target mapping's selector", func() {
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
		Expect(info.ExporterSelector).To(Equal("model=board"))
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

var _ = Describe("standaloneFlashCommand", func() {
	const mapped = "j storage flash --board-specific"
	DescribeTable("keeps an explicitly selected exporter on the generic command",
		func(req buildcontract.FlashRequest, targetDetected bool, want string) {
			Expect(standaloneFlashCommand(req, targetDetected, mapped)).To(Equal(want))
		},
		Entry("selector only, target detected", buildcontract.FlashRequest{ExporterSelector: "board=rpi"}, true, ""),
		Entry("name only, target detected", buildcontract.FlashRequest{ExporterName: "rpi-5"}, true, mapped),
		Entry("selector only, explicit target", buildcontract.FlashRequest{ExporterSelector: "board=rpi"}, false, mapped),
		Entry("selector and command, target detected", buildcontract.FlashRequest{ExporterSelector: "board=rpi", FlashCmd: "custom"}, true, "custom"),
		Entry("no selector, target detected", buildcontract.FlashRequest{}, true, mapped),
	)
})
