package buildapi

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestTestRunsWithBuildAPIRole goes through the routes against a real API
// server, with the CRD's rules and no more rights than the Build API has.
func TestTestRunsWithBuildAPIRole(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS or run make test for CRD admission tests")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, api.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	const user = "build-api"
	for _, object := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "test-ns"}},
		testRunsConfig(nil),
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: user, Namespace: "test-ns"}, Rules: generatedRules(t)},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: user, Namespace: "test-ns"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: user},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		},
	} {
		if err := admin.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	restricted, err := env.AddUser(envtest.User{Name: user}, nil)
	if err != nil {
		t.Fatal(err)
	}
	k8s, err := client.New(restricted.Config(), client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	server := newTestRunServer(t, k8s, nil)

	for _, tc := range []struct {
		name    string
		change  func(*buildcontract.TestRunRequest)
		wantErr string
	}{
		{name: "skipFlash without a lease", change: func(r *buildcontract.TestRunRequest) { r.SkipFlash = true }, wantErr: "skipFlash requires jumpstarter.leaseName"},
		{name: "suite without a command", change: func(r *buildcontract.TestRunRequest) { r.Suite = &api.TestSuite{Command: []string{}} }, wantErr: "spec.suite.command"},
		{name: "unknown release policy", change: func(r *buildcontract.TestRunRequest) { r.ReleaseLease = "Sometimes" }, wantErr: "spec.releaseLease"},
		{name: "time limit out of range", change: func(r *buildcontract.TestRunRequest) { r.TimeoutMinutes = 5000 }, wantErr: "spec.timeoutMinutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := callTestRuns(server, "alice", http.MethodPost, "", testRunRequest(tc.change))
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), tc.wantErr) {
				t.Fatalf("response: %d %s, want 400 with %q", response.Code, response.Body, tc.wantErr)
			}
			assertNoTestRuns(t, admin)
		})
	}

	t.Run("life of a run", func(t *testing.T) {
		do := func(method, path string, body any, want int) []byte {
			t.Helper()
			response := callTestRuns(server, "alice", method, path, body)
			if response.Code != want {
				t.Fatalf("%s %s: %d %s, want %d", method, path, response.Code, response.Body, want)
			}
			return response.Body.Bytes()
		}
		do(http.MethodPost, "", testRunRequest(func(r *buildcontract.TestRunRequest) {
			r.RegistryCredentials = &buildcontract.RegistryCredentials{Enabled: true, AuthType: authTypeUsernamePassword, Username: "me", Password: "secret"}
		}), http.StatusAccepted)
		run := &api.TestRun{}
		key := client.ObjectKey{Namespace: "test-ns", Name: "demo"}
		if err := admin.Get(t.Context(), key, run); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{run.Spec.Jumpstarter.ClientConfigSecretRef, run.Spec.Image.PullSecretRef} {
			secret := &corev1.Secret{}
			if err := admin.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: name}, secret); err != nil {
				t.Fatal(err)
			}
			if len(secret.OwnerReferences) != 1 || secret.OwnerReferences[0].UID != run.UID {
				t.Errorf("Secret %s is owned by %v, want run %s", name, secret.OwnerReferences, run.UID)
			}
		}
		var runs []buildcontract.TestRun
		if err := json.Unmarshal(do(http.MethodGet, "", nil, http.StatusOK), &runs); err != nil || len(runs) != 1 {
			t.Fatalf("runs = %v, %v", runs, err)
		}
		do(http.MethodGet, "/demo", nil, http.StatusOK)
		do(http.MethodPost, "/demo/cancel", nil, http.StatusOK)
		do(http.MethodDelete, "/demo", nil, http.StatusConflict)
		if err := admin.Get(t.Context(), key, run); err != nil {
			t.Fatal(err)
		}
		run.Status.Phase = api.TestRunCancelled
		if err := admin.Status().Update(t.Context(), run); err != nil {
			t.Fatal(err)
		}
		do(http.MethodDelete, "/demo", nil, http.StatusOK)
	})
}
