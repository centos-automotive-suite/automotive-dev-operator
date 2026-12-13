package buildapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/version"
	"github.com/gin-gonic/gin"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var _ = Describe("APIServer", func() {
	var (
		server *APIServer
		logger logr.Logger
	)

	BeforeEach(func() {
		gin.SetMode(gin.TestMode)
		logger = logr.Discard()
		server = newTestServer(GinkgoT(), nil)
		server.router = server.createRouter()
		server.server = &http.Server{Addr: server.addr, Handler: server.router}
	})

	AfterEach(func() {
		server = nil
	})

	Context("Server Creation", func() {
		It("should create a valid API server", func() {
			server = NewAPIServer(":0", logger)
			Expect(server).NotTo(BeNil())
			Expect(server.router).NotTo(BeNil())
			Expect(server.server).NotTo(BeNil())
			Expect(server.addr).To(Equal(":0"))
			Expect(server.log).To(Equal(logger))
		})
	})

	Context("Health Endpoint", func() {
		It("should return 200 OK for health check", func() {
			req, err := http.NewRequest("GET", "/v1/healthz", nil)
			Expect(err).NotTo(HaveOccurred())

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusOK))
			Expect(w.Body.String()).To(Equal("ok"))
		})
	})

	Context("Version header", func() {
		serverVersionAt := func(path string) string {
			req, err := http.NewRequest(http.MethodGet, path, nil)
			Expect(err).NotTo(HaveOccurred())
			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)
			return w.Header().Get(version.Header)
		}

		It("reports the server version on every response, including unknown routes", func() {
			DeferCleanup(func(v string) { version.Version = v }, version.Version)
			version.Version = "0.3.0"

			Expect(serverVersionAt("/v1/healthz")).To(Equal("0.3.0"))
			Expect(serverVersionAt("/v1/no-such-route")).To(Equal("0.3.0"))
		})

		It("reports dev when the binary was not stamped", func() {
			DeferCleanup(func(v string) { version.Version = v }, version.Version)
			version.Version = ""

			Expect(serverVersionAt("/v1/healthz")).To(Equal("dev"))
		})
	})

	Context("OpenAPI Endpoint", func() {
		It("should return OpenAPI spec", func() {
			req, err := http.NewRequest("GET", "/v1/openapi.yaml", nil)
			Expect(err).NotTo(HaveOccurred())

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusOK))
			Expect(w.Header().Get("Content-Type")).To(Equal("application/yaml"))
			Expect(w.Body.String()).NotTo(BeEmpty())
		})
	})

	Context("Builds Endpoints Authentication", func() {
		var testCases = []struct {
			method string
			path   string
		}{
			{"GET", "/v1/builds"},
			{"POST", "/v1/builds"},
			{"GET", "/v1/builds/test-build"},
			{"GET", "/v1/builds/test-build/logs"},
			{"POST", "/v1/builds/test-build/uploads"},
			{"POST", "/v1/builds/test-build/cancel"},
			{"DELETE", "/v1/builds/test-build"},
		}

		It("should require authentication for all builds endpoints", func() {
			for _, tc := range testCases {
				By(fmt.Sprintf("testing %s %s", tc.method, tc.path))

				req, err := http.NewRequest(tc.method, tc.path, nil)
				Expect(err).NotTo(HaveOccurred())

				w := httptest.NewRecorder()
				server.router.ServeHTTP(w, req)

				Expect(w.Code).To(Equal(http.StatusUnauthorized))
			}
		})
	})

	Context("Route Authentication", func() {
		// Only these routes may be reached without a token.
		public := map[string]bool{
			"GET /metrics":         true,
			"GET /v1/healthz":      true,
			"GET /v1/openapi.yaml": true,
			"GET /v1/auth/config":  true,
		}

		It("should require authentication for every other route", func() {
			routes := server.router.Routes()
			Expect(routes).To(ContainElement(HaveField("Path", "/v1/catalog/images")),
				"catalog routes must be registered for this test to cover them")
			for _, route := range routes {
				if public[route.Method+" "+route.Path] {
					continue
				}
				By(fmt.Sprintf("testing %s %s", route.Method, route.Path))
				path := strings.NewReplacer(":name", "x", ":run", "x").Replace(route.Path)
				req, err := http.NewRequest(route.Method, path, nil)
				Expect(err).NotTo(HaveOccurred())

				w := httptest.NewRecorder()
				server.router.ServeHTTP(w, req)

				Expect(w.Code).To(Equal(http.StatusUnauthorized), "%s %s", route.Method, route.Path)
			}
		})
	})

	Context("createBuild S3 validation", func() {
		var (
			originalNamespace    string
			hasOriginalNamespace bool
		)

		BeforeEach(func() {
			originalNamespace, hasOriginalNamespace = os.LookupEnv("BUILD_API_NAMESPACE")
			Expect(os.Setenv("BUILD_API_NAMESPACE", "test-ns")).To(Succeed())
			server.deps.loadOperatorConfig = func(_ context.Context, _ ctrlclient.Client, _ string) (*automotivev1alpha1.OperatorConfig, error) {
				return nil, k8serrors.NewNotFound(schema.GroupResource{}, "config")
			}
		})

		AfterEach(func() {
			if hasOriginalNamespace {
				Expect(os.Setenv("BUILD_API_NAMESPACE", originalNamespace)).To(Succeed())
			} else {
				Expect(os.Unsetenv("BUILD_API_NAMESPACE")).To(Succeed())
			}
		})

		newCreateBuildFakeClient := func(objs ...ctrlclient.Object) ctrlclient.Client {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			builder := fake.NewClientBuilder().WithScheme(scheme)
			for _, obj := range objs {
				builder = builder.WithObjects(obj)
			}
			return builder.Build()
		}

		It("should return 400 when both s3Credentials and s3CredentialsSecretName are set", func() {
			fakeClient := newCreateBuildFakeClient()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			body := `{
				"name": "test-build",
				"manifest": "name: test",
				"s3Bucket": "my-bucket",
				"s3Credentials": {"accessKeyId": "AKIA...", "secretAccessKey": "secret"},
				"s3CredentialsSecretName": "existing-secret"
			}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			Expect(w.Body.String()).To(ContainSubstring("cannot specify both"))
		})

		It("should reject a field it does not know instead of ignoring it", func() {
			// Rejected before the handler looks up the cluster: the test server
			// fails on any dependency call.
			body := `{"name": "test-build", "manifest": "name: test", "noSuchOption": true}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			var response map[string]string
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response["error"]).To(ContainSubstring(`unknown field "noSuchOption"`))
		})

		It("should accept s3Bucket without credentials for IAM-based auth", func() {
			fakeClient := newCreateBuildFakeClient()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			body := `{
				"name": "test-build",
				"manifest": "name: test",
				"s3Bucket": "my-bucket"
			}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusAccepted))
			var response buildcontract.BuildResponse
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response.Phase).To(Equal(phasePending))
		})

		It("should preserve a Git architecture fallback without setting the build architecture", func() {
			fakeClient := newCreateBuildFakeClient()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}
			body := `{"name":"git-build","gitSource":{"url":"https://git.example.com/os.git","manifestPath":"demo.aib.yml"},"architectureFallback":"x86_64"}`
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusAccepted), w.Body.String())
			var response buildcontract.BuildResponse
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			build := &automotivev1alpha1.ImageBuild{}
			Expect(fakeClient.Get(context.Background(), types.NamespacedName{Name: response.Name, Namespace: resolveNamespace()}, build)).To(Succeed())
			Expect(build.Spec.Architecture).To(BeEmpty())
			Expect(build.Annotations).To(HaveKeyWithValue(labels.DefaultArchitecture, "amd64"))
			build.Spec.Architecture = "amd64"
			build.Annotations[labels.ArchitectureSource] = "client-fallback"
			Expect(fakeClient.Update(context.Background(), build)).To(Succeed())
			show := httptest.NewRecorder()
			showContext, _ := gin.CreateTestContext(show)
			showContext.Request, _ = http.NewRequest(http.MethodGet, "/v1/builds/"+response.Name, nil)
			server.getBuild(showContext, response.Name)
			Expect(show.Code).To(Equal(http.StatusOK), show.Body.String())
			var shown buildcontract.BuildResponse
			Expect(json.Unmarshal(show.Body.Bytes(), &shown)).To(Succeed())
			Expect(shown.ArchitectureSource).To(Equal("client-fallback"))
		})

		It("should clean up inline S3 secret when ImageBuild creation fails", func() {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			Expect(corev1.AddToScheme(scheme)).To(Succeed())

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
						if _, ok := obj.(*automotivev1alpha1.ImageBuild); ok {
							return fmt.Errorf("simulated ImageBuild creation failure")
						}
						return c.Create(ctx, obj, opts...)
					},
				}).
				Build()

			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			body := `{
				"name": "test-build",
				"manifest": "name: test",
				"s3Bucket": "my-bucket",
				"s3Credentials": {"accessKeyId": "AKIA_TEST", "secretAccessKey": "secret_test"}
			}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusInternalServerError))

			// Verify the generated S3 secret was cleaned up
			secretList := &corev1.SecretList{}
			Expect(fakeClient.List(context.Background(), secretList)).To(Succeed())
			for _, s := range secretList.Items {
				Expect(s.Labels).NotTo(HaveKeyWithValue(labels.ResourceType, "s3-auth"),
					"inline S3 secret should have been deleted after ImageBuild creation failure")
			}
		})

		It("should create ImageBuild with insecureSkipTLSVerify set to true", func() {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			Expect(corev1.AddToScheme(scheme)).To(Succeed())
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			body := `{
				"name": "test-tls-build",
				"manifest": "name: test",
				"s3Bucket": "my-bucket",
				"s3Endpoint": "https://minio.example.com",
				"s3InsecureSkipTLSVerify": true,
				"s3Credentials": {"accessKeyId": "AKIA", "secretAccessKey": "secret"}
			}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusAccepted))

			// Verify the created ImageBuild has insecureSkipTLSVerify set
			buildList := &automotivev1alpha1.ImageBuildList{}
			Expect(fakeClient.List(context.Background(), buildList)).To(Succeed())
			Expect(buildList.Items).To(HaveLen(1))
			created := buildList.Items[0]
			Expect(created.Spec.Export.Disk.S3).NotTo(BeNil())
			Expect(created.Spec.Export.Disk.S3.InsecureSkipTLSVerify).To(BeTrue())
			Expect(created.Spec.Export.Disk.S3.Endpoint).To(Equal("https://minio.example.com"))
		})

		It("should create ImageBuild with insecureSkipTLSVerify defaulting to false", func() {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			Expect(corev1.AddToScheme(scheme)).To(Succeed())
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			body := `{
				"name": "test-tls-default",
				"manifest": "name: test",
				"s3Bucket": "my-bucket",
				"s3Credentials": {"accessKeyId": "AKIA", "secretAccessKey": "secret"}
			}`

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			server.createBuild(c)

			Expect(w.Code).To(Equal(http.StatusAccepted))

			buildList := &automotivev1alpha1.ImageBuildList{}
			Expect(fakeClient.List(context.Background(), buildList)).To(Succeed())
			Expect(buildList.Items).To(HaveLen(1))
			created := buildList.Items[0]
			Expect(created.Spec.Export.Disk.S3).NotTo(BeNil())
			Expect(created.Spec.Export.Disk.S3.InsecureSkipTLSVerify).To(BeFalse())
		})
	})

	Context("Delete Build", func() {
		var (
			originalNamespace    string
			hasOriginalNamespace bool
		)

		BeforeEach(func() {
			originalNamespace, hasOriginalNamespace = os.LookupEnv("BUILD_API_NAMESPACE")
			Expect(os.Setenv("BUILD_API_NAMESPACE", "test-ns")).To(Succeed())
		})

		AfterEach(func() {
			if hasOriginalNamespace {
				Expect(os.Setenv("BUILD_API_NAMESPACE", originalNamespace)).To(Succeed())
			} else {
				Expect(os.Unsetenv("BUILD_API_NAMESPACE")).To(Succeed())
			}
		})

		newTestBuild := func(name, owner string, useServiceAccountAuth bool, containerPush, exportOCI string) *automotivev1alpha1.ImageBuild {
			build := &automotivev1alpha1.ImageBuild{}
			build.Name = name
			build.Namespace = "test-ns"
			build.Annotations = map[string]string{
				labels.RequestedBy: owner,
			}
			if useServiceAccountAuth || containerPush != "" || exportOCI != "" {
				build.Spec.Export = &automotivev1alpha1.ExportSpec{
					UseServiceAccountAuth: useServiceAccountAuth,
					Container:             containerPush,
				}
				if exportOCI != "" {
					build.Spec.Export.Disk = &automotivev1alpha1.DiskExport{OCI: exportOCI}
				}
			}
			return build
		}

		newFakeClient := func(objs ...ctrlclient.Object) ctrlclient.Client {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			builder := fake.NewClientBuilder().WithScheme(scheme)
			for _, obj := range objs {
				builder = builder.WithObjects(obj)
			}
			return builder.Build()
		}

		It("should return 404 when build does not exist", func() {
			fakeClient := newFakeClient()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodDelete, "/v1/builds/nonexistent", nil)
			c.Set("requester", "alice")

			server.deleteBuild(c, "nonexistent")

			Expect(w.Code).To(Equal(http.StatusNotFound))
			Expect(w.Body.String()).To(ContainSubstring("build not found"))
		})

		It("should return 403 when user does not own the build", func() {
			build := newTestBuild("my-build", "alice", false, "", "")
			fakeClient := newFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodDelete, "/v1/builds/my-build", nil)
			c.Set("requester", "bob")

			server.deleteBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusForbidden))
			Expect(w.Body.String()).To(ContainSubstring("you can only delete your own builds"))
		})

		It("should delete a build owned by the requester", func() {
			build := newTestBuild("my-build", "alice", false, "", "")
			fakeClient := newFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodDelete, "/v1/builds/my-build", nil)
			c.Set("requester", "alice")

			server.deleteBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusOK))
			var resp map[string]string
			Expect(json.Unmarshal(w.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp["message"]).To(ContainSubstring("my-build"))
			Expect(resp["message"]).To(ContainSubstring("deleted"))

			// Verify build was actually deleted
			err := fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-build", Namespace: "test-ns",
			}, &automotivev1alpha1.ImageBuild{})
			Expect(k8serrors.IsNotFound(err)).To(BeTrue())
		})

		It("should delete ImageStreamTags and empty ImageStream when build used internal registry", func() {
			containerPush := defaultInternalRegistryURL + "/test-ns/my-ir-build:bootc"
			build := newTestBuild("my-ir-build", "alice", true, containerPush, "")

			// Pre-create ImageStream (with no status tags — simulates empty after tag deletion)
			is := &unstructured.Unstructured{}
			is.SetGroupVersionKind(schema.GroupVersionKind{
				Group: "image.openshift.io", Version: "v1", Kind: "ImageStream",
			})
			is.SetName("my-ir-build")
			is.SetNamespace("test-ns")
			is.SetAnnotations(map[string]string{labels.RequestedBy: "alice"})

			// Pre-create ImageStreamTag
			ist := &unstructured.Unstructured{}
			ist.SetGroupVersionKind(schema.GroupVersionKind{
				Group: "image.openshift.io", Version: "v1", Kind: "ImageStreamTag",
			})
			ist.SetName("my-ir-build:bootc")
			ist.SetNamespace("test-ns")

			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			for _, gvk := range []schema.GroupVersionKind{
				{Group: "image.openshift.io", Version: "v1", Kind: "ImageStream"},
				{Group: "image.openshift.io", Version: "v1", Kind: "ImageStreamList"},
				{Group: "image.openshift.io", Version: "v1", Kind: "ImageStreamTag"},
				{Group: "image.openshift.io", Version: "v1", Kind: "ImageStreamTagList"},
			} {
				if gvk.Kind == "ImageStreamList" || gvk.Kind == "ImageStreamTagList" {
					scheme.AddKnownTypeWithName(gvk, &unstructured.UnstructuredList{})
				} else {
					scheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
				}
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(build, is, ist).
				Build()

			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodDelete, "/v1/builds/my-ir-build", nil)
			c.Set("requester", "alice")

			server.deleteBuild(c, "my-ir-build")

			Expect(w.Code).To(Equal(http.StatusOK))

			// Verify ImageStreamTag was deleted
			istCheck := &unstructured.Unstructured{}
			istCheck.SetGroupVersionKind(schema.GroupVersionKind{
				Group: "image.openshift.io", Version: "v1", Kind: "ImageStreamTag",
			})
			err := fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-ir-build:bootc", Namespace: "test-ns",
			}, istCheck)
			Expect(k8serrors.IsNotFound(err)).To(BeTrue())

			// Verify empty ImageStream was also deleted
			isCheck := &unstructured.Unstructured{}
			isCheck.SetGroupVersionKind(schema.GroupVersionKind{
				Group: "image.openshift.io", Version: "v1", Kind: "ImageStream",
			})
			err = fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-ir-build", Namespace: "test-ns",
			}, isCheck)
			Expect(k8serrors.IsNotFound(err)).To(BeTrue())
		})
	})

	Context("Cancel Build", func() {
		var (
			originalNamespace    string
			hasOriginalNamespace bool
		)

		BeforeEach(func() {
			originalNamespace, hasOriginalNamespace = os.LookupEnv("BUILD_API_NAMESPACE")
			Expect(os.Setenv("BUILD_API_NAMESPACE", "test-ns")).To(Succeed())
		})

		AfterEach(func() {
			if hasOriginalNamespace {
				Expect(os.Setenv("BUILD_API_NAMESPACE", originalNamespace)).To(Succeed())
			} else {
				Expect(os.Unsetenv("BUILD_API_NAMESPACE")).To(Succeed())
			}
		})

		newCancelTestBuild := func(phase, pipelineRunName string) *automotivev1alpha1.ImageBuild {
			build := &automotivev1alpha1.ImageBuild{}
			build.Name = "my-build"
			build.Namespace = testNamespace
			build.Annotations = map[string]string{
				labels.RequestedBy: "alice",
			}
			build.Status.Phase = phase
			build.Status.PipelineRunName = pipelineRunName
			return build
		}

		newCancelFakeClient := func(objs ...ctrlclient.Object) ctrlclient.Client {
			scheme := runtime.NewScheme()
			Expect(automotivev1alpha1.AddToScheme(scheme)).To(Succeed())
			Expect(tektonv1.AddToScheme(scheme)).To(Succeed())
			return fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objs...).
				WithStatusSubresource(&automotivev1alpha1.ImageBuild{}, &tektonv1.PipelineRun{}).
				Build()
		}

		// withTektonWriteDuringCancel returns a client on which write changes
		// the PipelineRun's status right after the handler first reads it, as
		// Tekton does to a running PipelineRun, so the resourceVersion the
		// handler read is stale by the time it writes.
		withTektonWriteDuringCancel := func(base ctrlclient.Client, write func(*tektonv1.PipelineRun)) (ctrlclient.Client, *bool) {
			wrote := false
			return interceptor.NewClient(base.(ctrlclient.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := c.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if _, ok := obj.(*tektonv1.PipelineRun); !ok || wrote {
						return nil
					}
					wrote = true
					fresh := &tektonv1.PipelineRun{}
					if err := c.Get(ctx, key, fresh); err != nil {
						return err
					}
					write(fresh)
					return c.Status().Update(ctx, fresh)
				},
			}), &wrote
		}

		It("should return 404 when build does not exist", func() {
			fakeClient := newCancelFakeClient()
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/nonexistent/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "nonexistent")

			Expect(w.Code).To(Equal(http.StatusNotFound))
			Expect(w.Body.String()).To(ContainSubstring("build not found"))
		})

		It("should return 403 when user does not own the build", func() {
			build := newCancelTestBuild("Building", "")
			fakeClient := newCancelFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "bob")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusForbidden))
			Expect(w.Body.String()).To(ContainSubstring("you can only cancel your own builds"))
		})

		It("should return 409 when build is already completed", func() {
			build := newCancelTestBuild("Completed", "")
			fakeClient := newCancelFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusConflict))
			Expect(w.Body.String()).To(ContainSubstring("cannot be cancelled"))
		})

		It("should return 409 when build has already failed", func() {
			build := newCancelTestBuild("Failed", "")
			fakeClient := newCancelFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusConflict))
			Expect(w.Body.String()).To(ContainSubstring("cannot be cancelled"))
		})

		It("should cancel a pending build without a PipelineRun", func() {
			build := newCancelTestBuild("Pending", "")
			fakeClient := newCancelFakeClient(build)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusOK))
			var resp map[string]string
			Expect(json.Unmarshal(w.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp["message"]).To(ContainSubstring("cancelled"))

			// Verify ImageBuild status was updated
			updated := &automotivev1alpha1.ImageBuild{}
			Expect(fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-build", Namespace: testNamespace,
			}, updated)).To(Succeed())
			Expect(updated.Status.Phase).To(Equal("Pending"))
			Expect(updated.Annotations["automotive.sdv.cloud.redhat.com/cancel-requested"]).To(Equal("true"))
			Expect(updated.Status.CompletionTime).To(BeNil())
		})

		It("should retry a conflicting cancellation annotation update", func() {
			build := newCancelTestBuild("Pending", "")
			baseClient := newCancelFakeClient(build)
			updateAttempts := 0
			fakeClient := interceptor.NewClient(baseClient.(ctrlclient.WithWatch), interceptor.Funcs{
				Update: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.UpdateOption) error {
					if _, ok := obj.(*automotivev1alpha1.ImageBuild); ok {
						updateAttempts++
						if updateAttempts == 1 {
							fresh := &automotivev1alpha1.ImageBuild{}
							if err := c.Get(ctx, ctrlclient.ObjectKeyFromObject(obj), fresh); err != nil {
								return err
							}
							fresh.Status.Message = "reconciled concurrently"
							if err := c.Status().Update(ctx, fresh); err != nil {
								return err
							}
							return k8serrors.NewConflict(schema.GroupResource{
								Group: automotivev1alpha1.GroupVersion.Group, Resource: "imagebuilds",
							}, obj.GetName(), fmt.Errorf("reconciled concurrently"))
						}
					}
					return c.Update(ctx, obj, opts...)
				},
			})
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusOK))
			Expect(updateAttempts).To(Equal(2))
			updated := &automotivev1alpha1.ImageBuild{}
			Expect(baseClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(build), updated)).To(Succeed())
			Expect(updated.Annotations[terminal.CancellationAnnotation]).To(Equal("true"))
			Expect(updated.Status.Message).To(Equal("reconciled concurrently"))
		})

		It("should return 409 when PipelineRun already completed", func() {
			build := newCancelTestBuild("Building", "my-build-pr")
			completionTime := metav1.Now()
			pipelineRun := &tektonv1.PipelineRun{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-build-pr",
					Namespace: testNamespace,
				},
				Status: tektonv1.PipelineRunStatus{
					PipelineRunStatusFields: tektonv1.PipelineRunStatusFields{
						CompletionTime: &completionTime,
					},
				},
			}
			fakeClient := newCancelFakeClient(build, pipelineRun)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusConflict))
			Expect(w.Body.String()).To(ContainSubstring("already completed"))
		})

		It("should cancel a building build and patch its PipelineRun", func() {
			build := newCancelTestBuild("Building", "my-build-pr")
			pipelineRun := &tektonv1.PipelineRun{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-build-pr",
					Namespace: testNamespace,
				},
			}
			fakeClient := newCancelFakeClient(build, pipelineRun)
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(w.Code).To(Equal(http.StatusOK))

			// Verify PipelineRun was patched with Cancelled status
			updatedPR := &tektonv1.PipelineRun{}
			Expect(fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-build-pr", Namespace: testNamespace,
			}, updatedPR)).To(Succeed())
			Expect(string(updatedPR.Spec.Status)).To(Equal("Cancelled"))

			// Verify ImageBuild status was updated
			updated := &automotivev1alpha1.ImageBuild{}
			Expect(fakeClient.Get(context.Background(), types.NamespacedName{
				Name: "my-build", Namespace: testNamespace,
			}, updated)).To(Succeed())
			Expect(updated.Status.Phase).To(Equal("Building"))
			Expect(updated.Annotations["automotive.sdv.cloud.redhat.com/cancel-requested"]).To(Equal("true"))
			Expect(updated.Status.CompletionTime).To(BeNil())
		})

		It("should cancel a PipelineRun whose status Tekton writes during the request", func() {
			build := newCancelTestBuild("Building", "my-build-pr")
			pipelineRun := &tektonv1.PipelineRun{
				ObjectMeta: metav1.ObjectMeta{Name: "my-build-pr", Namespace: testNamespace},
			}
			baseClient := newCancelFakeClient(build, pipelineRun)
			fakeClient, tektonWrote := withTektonWriteDuringCancel(baseClient, func(pr *tektonv1.PipelineRun) {
				startTime := metav1.Now()
				pr.Status.StartTime = &startTime
			})
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(*tektonWrote).To(BeTrue())
			Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
			updatedPR := &tektonv1.PipelineRun{}
			Expect(baseClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(pipelineRun), updatedPR)).To(Succeed())
			Expect(string(updatedPR.Spec.Status)).To(Equal(tektonv1.PipelineRunSpecStatusCancelled))
			Expect(updatedPR.Status.StartTime).NotTo(BeNil(), "Tekton's concurrent status write should be kept")
			updated := &automotivev1alpha1.ImageBuild{}
			Expect(baseClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(build), updated)).To(Succeed())
			Expect(updated.Annotations[terminal.CancellationAnnotation]).To(Equal("true"))
		})

		It("should return 409 when the PipelineRun completes during the request", func() {
			build := newCancelTestBuild("Building", "my-build-pr")
			pipelineRun := &tektonv1.PipelineRun{
				ObjectMeta: metav1.ObjectMeta{Name: "my-build-pr", Namespace: testNamespace},
			}
			baseClient := newCancelFakeClient(build, pipelineRun)
			fakeClient, tektonWrote := withTektonWriteDuringCancel(baseClient, func(pr *tektonv1.PipelineRun) {
				completionTime := metav1.Now()
				pr.Status.CompletionTime = &completionTime
			})
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return fakeClient, nil
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodPost, "/v1/builds/my-build/cancel", nil)
			c.Set("requester", "alice")

			server.cancelBuild(c, "my-build")

			Expect(*tektonWrote).To(BeTrue())
			Expect(w.Code).To(Equal(http.StatusConflict), w.Body.String())
			Expect(w.Body.String()).To(ContainSubstring("already completed"))
			updatedPR := &tektonv1.PipelineRun{}
			Expect(baseClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(pipelineRun), updatedPR)).To(Succeed())
			Expect(updatedPR.Spec.Status).To(BeEmpty())
			updated := &automotivev1alpha1.ImageBuild{}
			Expect(baseClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(build), updated)).To(Succeed())
			Expect(updated.Annotations).NotTo(HaveKey(terminal.CancellationAnnotation))
		})
	})

	Context("OperatorConfig Endpoint", func() {
		var (
			originalNamespace    string
			hasOriginalNamespace bool
		)

		BeforeEach(func() {
			originalNamespace, hasOriginalNamespace = os.LookupEnv("BUILD_API_NAMESPACE")
			Expect(os.Setenv("BUILD_API_NAMESPACE", "default")).To(Succeed())
		})

		AfterEach(func() {
			if hasOriginalNamespace {
				Expect(os.Setenv("BUILD_API_NAMESPACE", originalNamespace)).To(Succeed())
			} else {
				Expect(os.Unsetenv("BUILD_API_NAMESPACE")).To(Succeed())
			}
		})

		It("should return default AIB image when config resource is not found", func() {
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return nil, nil
			}
			server.deps.loadOperatorConfig = func(_ context.Context, _ ctrlclient.Client, _ string) (*automotivev1alpha1.OperatorConfig, error) {
				return nil, k8serrors.NewNotFound(
					schema.GroupResource{
						Group:    "automotive.sdv.cloud.redhat.com",
						Resource: "operatorconfigs",
					},
					"config",
				)
			}

			req, err := http.NewRequest(http.MethodGet, "/v1/config", nil)
			Expect(err).NotTo(HaveOccurred())
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = req
			c.Set("reqID", "test-req-id")

			server.handleGetOperatorConfig(c)

			Expect(w.Code).To(Equal(http.StatusOK))
			var response buildcontract.OperatorConfigResponse
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response.AutomotiveImageBuilder).To(Equal(automotivev1alpha1.DefaultAutomotiveImageBuilderImage))
			Expect(response.JumpstarterTargets).To(BeNil())
			Expect(response.TargetDefaults).To(BeNil())
		})

		It("should return jumpstarter targets and target defaults when config exists", func() {
			config := &automotivev1alpha1.OperatorConfig{
				Spec: automotivev1alpha1.OperatorConfigSpec{
					Jumpstarter: &automotivev1alpha1.JumpstarterConfig{
						TargetMappings: map[string]automotivev1alpha1.JumpstarterTargetMapping{
							"qemu": {
								Selector: "board-type=qemu",
							},
							"ebbr": {
								Selector: "board-type=ebbr",
								FlashCmd: "j storage flash ${IMAGE}",
							},
						},
					},
				},
			}

			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return nil, nil
			}
			server.deps.loadOperatorConfig = func(_ context.Context, _ ctrlclient.Client, _ string) (*automotivev1alpha1.OperatorConfig, error) {
				return config, nil
			}
			server.deps.loadTargetDefaults = func(_ context.Context, _ ctrlclient.Client, _ string) (map[string]buildcontract.TargetDefaults, error) {
				return map[string]buildcontract.TargetDefaults{
					"ebbr": {Architecture: "arm64", ExtraArgs: []string{"--separate-partitions"}},
				}, nil
			}

			req, err := http.NewRequest(http.MethodGet, "/v1/config", nil)
			Expect(err).NotTo(HaveOccurred())
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = req
			c.Set("reqID", "test-req-id")

			server.handleGetOperatorConfig(c)

			Expect(w.Code).To(Equal(http.StatusOK))
			var response buildcontract.OperatorConfigResponse
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response.JumpstarterTargets).To(HaveLen(2))
			Expect(response.JumpstarterTargets["qemu"]).To(Equal(buildcontract.JumpstarterTarget{Selector: "board-type=qemu"}))
			Expect(response.JumpstarterTargets["ebbr"]).To(Equal(buildcontract.JumpstarterTarget{
				Selector: "board-type=ebbr",
				FlashCmd: "j storage flash ${IMAGE}",
			}))
			Expect(response.TargetDefaults).To(HaveLen(1))
			Expect(response.TargetDefaults["ebbr"]).To(Equal(buildcontract.TargetDefaults{
				Architecture: "arm64",
				ExtraArgs:    []string{"--separate-partitions"},
			}))
		})

		It("should return per-target validation hints in target defaults", func() {
			config := &automotivev1alpha1.OperatorConfig{
				Spec: automotivev1alpha1.OperatorConfigSpec{},
			}
			server.deps.getClientFromRequest = func(_ *gin.Context) (ctrlclient.Client, error) {
				return nil, nil
			}
			server.deps.loadOperatorConfig = func(_ context.Context, _ ctrlclient.Client, _ string) (*automotivev1alpha1.OperatorConfig, error) {
				return config, nil
			}
			server.deps.loadTargetDefaults = func(_ context.Context, _ ctrlclient.Client, _ string) (map[string]buildcontract.TargetDefaults, error) {
				return map[string]buildcontract.TargetDefaults{
					"qemu": {
						DefaultFormat:         "raw",
						AcceptedFormats:       []string{"qcow2", "raw"},
						AcceptedArchitectures: []string{"amd64", "arm64"},
					},
				}, nil
			}

			req, err := http.NewRequest(http.MethodGet, "/v1/config", nil)
			Expect(err).NotTo(HaveOccurred())
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = req
			c.Set("reqID", "test-req-id")

			server.handleGetOperatorConfig(c)

			Expect(w.Code).To(Equal(http.StatusOK))
			var response buildcontract.OperatorConfigResponse
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response.TargetDefaults).To(HaveLen(1))
			Expect(response.TargetDefaults["qemu"].AcceptedFormats).To(ConsistOf("qcow2", "raw"))
			Expect(response.TargetDefaults["qemu"].AcceptedArchitectures).To(ConsistOf("amd64", "arm64"))
		})
	})

	Context("Server Lifecycle", func() {
		It("should start and stop gracefully", func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			errChan := make(chan error, 1)
			go func() {
				errChan <- server.Start(ctx)
			}()

			time.Sleep(100 * time.Millisecond)

			cancel()

			Eventually(errChan, 2*time.Second).Should(Receive(BeNil()))
		})
	})

	Context("Integration with Kubernetes", func() {
		BeforeEach(func() {
			if os.Getenv("KUBECONFIG") == "" && os.Getenv("KUBERNETES_SERVICE_HOST") == "" {
				Skip("no kubernetes configuration found")
			}
		})

		It("should be able to connect to Kubernetes cluster", func() {
			req, err := http.NewRequest("GET", "/v1/healthz", nil)
			Expect(err).NotTo(HaveOccurred())

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusOK))
			Expect(w.Body.String()).To(Equal("ok"))
		})
	})
})

var _ = Describe("APIServer Performance", func() {
	var (
		server *APIServer
	)

	BeforeEach(func() {
		gin.SetMode(gin.TestMode)
		server = NewAPIServer(":0", logr.Discard())
	})

	It("should handle health endpoint requests", func() {
		req, _ := http.NewRequest("GET", "/v1/healthz", nil)

		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)

		Expect(w.Code).To(Equal(http.StatusOK))
	})

	It("should handle openapi endpoint requests efficiently", func() {
		req, _ := http.NewRequest("GET", "/v1/openapi.yaml", nil)

		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)

		Expect(w.Code).To(Equal(http.StatusOK))
	})

	Context("buildProducedArtifacts", func() {
		DescribeTable("returns correct result for each phase",
			func(phase string, expected bool) {
				build := &automotivev1alpha1.ImageBuild{
					Status: automotivev1alpha1.ImageBuildStatus{Phase: phase},
				}
				Expect(buildProducedArtifacts(build)).To(Equal(expected))
			},
			Entry("Pending", phasePending, false),
			Entry("Uploading", phaseUploading, false),
			Entry("Building", phaseBuilding, false),
			Entry("Completed", phaseCompleted, true),
			Entry("Cancelled", phaseCancelled, false),
			Entry("Failed", phaseFailed, false),
		)
	})
})
