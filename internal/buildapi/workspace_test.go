package buildapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
)

// Without workspaces config only the default toolchain image is allowed.
func TestWorkspaceCustomImageRejectedWithoutOperatorConfig(t *testing.T) {
	k8s := newFakeClient()
	response := postWorkspaceAs(t, k8s, "alice", `{"name":"demo","toolchainImage":"quay.io/evil/rogue:latest"}`)
	if response.Code != http.StatusForbidden {
		t.Fatalf("response: %d %s, want 403", response.Code, response.Body)
	}
	err := k8s.Get(t.Context(), types.NamespacedName{Namespace: "test-ns", Name: "demo"}, &automotivev1alpha1.Workspace{})
	if !k8serrors.IsNotFound(err) {
		t.Fatalf("workspace created with a disallowed image: %v", err)
	}
}

func TestLeaseUpdateAllowed(t *testing.T) {
	empty, old := "", "lease-old"
	for _, tc := range []struct {
		name, current, newLease string
		expected                *string
		want                    bool
	}{
		{name: "already on the new lease", current: "lease-new", newLease: "lease-new", expected: &old, want: true},
		{name: "no expectation keeps the old behaviour", current: "lease-user", newLease: "lease-new", want: true},
		{name: "expected lease still current", current: "lease-old", newLease: "lease-new", expected: &old, want: true},
		{name: "expected no lease and workspace is empty", current: "", newLease: "lease-new", expected: &empty, want: true},
		{name: "intervening choice", current: "lease-user", newLease: "lease-new", expected: &old},
		{name: "expected no lease but one was set", current: "lease-user", newLease: "lease-new", expected: &empty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := leaseUpdateAllowed(tc.current, tc.newLease, tc.expected); got != tc.want {
				t.Fatalf("leaseUpdateAllowed(%q, %q, %v) = %t, want %t", tc.current, tc.newLease, tc.expected, got, tc.want)
			}
		})
	}
}

var _ = Describe("Workspace API", func() {
	var (
		server    *APIServer
		authToken string
	)

	BeforeEach(func() {
		gin.SetMode(gin.TestMode)
		server = newTestServer(GinkgoT(), nil)
		server.internalJWT = &internalJWTConfig{
			issuer: "workspace-test", audience: "workspace-api", key: []byte("workspace-test-signing-key-32-bytes"),
		}
		server.router = server.createRouter()
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
			Issuer: server.internalJWT.issuer, Audience: jwt.ClaimStrings{server.internalJWT.audience},
			Subject: "workspace-user", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		})
		var err error
		authToken, err = token.SignedString(server.internalJWT.key)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		server = nil
	})

	Context("Authentication", func() {
		var testCases = []struct {
			method string
			path   string
		}{
			{"POST", "/v1/workspaces"},
			{"GET", "/v1/workspaces"},
			{"GET", "/v1/workspaces/my-app"},
			{"DELETE", "/v1/workspaces/my-app"},
			{"POST", "/v1/workspaces/my-app/start"},
			{"POST", "/v1/workspaces/my-app/stop"},
			{"POST", "/v1/workspaces/my-app/sync"},
			{"POST", "/v1/workspaces/my-app/sync/plan"},
			{"POST", "/v1/workspaces/my-app/runs"},
			{"GET", "/v1/workspaces/my-app/runs"},
			{"DELETE", "/v1/workspaces/my-app/runs/run"},
			{"GET", "/v1/workspaces/my-app/runs/run"},
			{"GET", "/v1/workspaces/my-app/runs/run/logs"},
			{"POST", "/v1/workspaces/my-app/runs/run/cancel"},
			{"POST", "/v1/workspaces/my-app/deploy"},
		}

		It("should require authentication for all workspace endpoints", func() {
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

	Context("Create Workspace", func() {
		It("should reject memory below the container runtime minimum", func() {
			_, err := buildWorkspaceResources("", "4", nil)
			Expect(err).To(MatchError(`invalid --memory value "4": must be at least 6Mi`))
		})

		It("should reject request with missing name", func() {
			body, _ := json.Marshal(buildcontract.WorkspaceRequest{})
			req, err := http.NewRequest("POST", "/v1/workspaces", bytes.NewReader(body))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+authToken)

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			Expect(w.Body.String()).To(MatchJSON(`{"error":"name is required"}`))
		})

		It("should reject invalid JSON", func() {
			req, err := http.NewRequest("POST", "/v1/workspaces", bytes.NewReader([]byte("not json")))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+authToken)

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			Expect(w.Body.String()).To(ContainSubstring("invalid JSON request"))
		})

		It("should reject a field it does not know instead of ignoring it", func() {
			body := []byte(`{"name": "my-ws", "noSuchOption": true}`)
			req, err := http.NewRequest("POST", "/v1/workspaces", bytes.NewReader(body))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+authToken)

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			var response map[string]string
			Expect(json.Unmarshal(w.Body.Bytes(), &response)).To(Succeed())
			Expect(response["error"]).To(ContainSubstring(`unknown field "noSuchOption"`))
		})
	})

	Context("Workspace response", func() {
		DescribeTable("status mapping",
			func(stopped bool, status automotivev1alpha1.WorkspaceStatus, wantPhase, wantReason, wantMessage string) {
				response := workspaceResponseFromCR(&automotivev1alpha1.Workspace{
					Spec:   automotivev1alpha1.WorkspaceSpec{Stopped: stopped},
					Status: status,
				})

				Expect(response.Phase).To(Equal(wantPhase))
				Expect(response.Reason).To(Equal(wantReason))
				Expect(response.Message).To(Equal(wantMessage))
			},
			Entry("propagates reason and message", false,
				automotivev1alpha1.WorkspaceStatus{
					Phase:   "Failed",
					Reason:  automotivev1alpha1.WorkspaceReasonContainerRuntimeError,
					Message: "container toolchain: CreateContainerError",
				},
				"Failed", string(automotivev1alpha1.WorkspaceReasonContainerRuntimeError), "container toolchain: CreateContainerError"),
			Entry("clears stale status while stopping", true,
				automotivev1alpha1.WorkspaceStatus{
					Phase:   "Failed",
					Reason:  automotivev1alpha1.WorkspaceReasonContainerRuntimeError,
					Message: "container toolchain: CreateContainerError",
				},
				"Stopping", "", ""),
			Entry("clears stale status while starting", false,
				automotivev1alpha1.WorkspaceStatus{
					Phase:   "Stopped",
					Reason:  automotivev1alpha1.WorkspaceReasonAutoPaused,
					Message: "Auto-paused after 30m of inactivity",
				},
				"Starting", "", ""),
		)
	})

	Context("Exec Workspace", func() {
		// Commands go through runs on the workspace agent, not pod exec.
		It("is not served", func() {
			req, err := http.NewRequest("POST", "/v1/workspaces/my-app/exec", bytes.NewReader([]byte(`{"command":"true"}`)))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+authToken)

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusNotFound))
		})
	})

	Context("Deploy Workspace", func() {
		It("should reject request with missing fields", func() {
			body, _ := json.Marshal(buildcontract.WorkspaceDeployRequest{})
			req, err := http.NewRequest("POST", "/v1/workspaces/my-app/deploy", bytes.NewReader(body))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+authToken)

			w := httptest.NewRecorder()
			server.router.ServeHTTP(w, req)

			Expect(w.Code).To(Equal(http.StatusBadRequest))
			Expect(w.Body.String()).To(MatchJSON(`{"error":"at least one artifact mapping is required"}`))
		})
	})
})
