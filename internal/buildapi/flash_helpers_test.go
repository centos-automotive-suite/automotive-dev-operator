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

	It("rejects S3 catalog images, which cannot be flashed", func() {
		img := &automotivev1alpha1.CatalogImage{
			ObjectMeta: metav1.ObjectMeta{Name: "qa-s3", Namespace: "test-ns"},
			Spec: automotivev1alpha1.CatalogImageSpec{S3: &automotivev1alpha1.CatalogS3Location{
				Bucket: "builds", MetadataKey: "ws/disk.raw.xz.metadata.json",
			}},
			Status: automotivev1alpha1.CatalogImageStatus{Phase: automotivev1alpha1.CatalogImagePhaseAvailable},
		}
		_, httpErr := resolveFlashImageFromCatalog(context.Background(), newCatalogClient(img), "test-ns", "qa-s3")
		Expect(httpErr).NotTo(BeNil())
		Expect(httpErr.code).To(Equal(http.StatusBadRequest))
		Expect(httpErr.message).To(ContainSubstring("stored in S3"))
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
