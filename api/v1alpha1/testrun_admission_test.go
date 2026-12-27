package v1alpha1

import (
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestTestRunAdmission checks against a real API server which TestRuns are
// admitted, and that neither a spec nor a verdict can change afterwards.
func TestTestRunAdmission(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS or run make test for CRD admission tests")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{getCRDPath()}, ErrorIfCRDPathMissing: true}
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
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	k8s, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	newRun := func(change func(*TestRunSpec)) *TestRun {
		run := &TestRun{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "demo-", Namespace: "default"},
			Spec: TestRunSpec{
				Image:       TestRunImage{Ref: "quay.io/org/disk@sha256:" + strings.Repeat("a", 64)},
				Target:      "ride4",
				Jumpstarter: FlashSpec{ClientConfigSecretRef: "client"},
			},
		}
		if change != nil {
			change(&run.Spec)
		}
		return run
	}
	for _, tc := range []struct {
		name    string
		change  func(*TestRunSpec)
		wantErr string
	}{
		{name: "boot check"},
		{name: "selector instead of a target", change: func(s *TestRunSpec) {
			s.Target, s.Jumpstarter.ExporterSelector = "", "board=ride4"
		}},
		{name: "skipFlash on a leased board", change: func(s *TestRunSpec) {
			s.SkipFlash, s.Jumpstarter.LeaseName = true, "lease-1"
		}},
		{name: "image by tag", change: func(s *TestRunSpec) { s.Image.Ref = "quay.io/org/disk:v1" }, wantErr: "spec.image.ref"},
		{name: "neither target nor selector", change: func(s *TestRunSpec) { s.Target = "" }, wantErr: "target or jumpstarter.exporterSelector is required"},
		{name: "no Jumpstarter client", change: func(s *TestRunSpec) { s.Jumpstarter.ClientConfigSecretRef = "" }, wantErr: "clientConfigSecretRef is required"},
		{name: "skipFlash without a lease", change: func(s *TestRunSpec) { s.SkipFlash = true }, wantErr: "skipFlash requires jumpstarter.leaseName"},
		{name: "suite without a command", change: func(s *TestRunSpec) { s.Suite = &TestSuite{Command: []string{}} }, wantErr: "spec.suite.command"},
		{name: "suite repository with credentials in its URL", change: func(s *TestRunSpec) {
			s.Suite = &TestSuite{Command: []string{"true"}, Git: &TestSuiteGit{URL: "https://user:token@example.com/repo"}}
		}, wantErr: "spec.suite.git.url"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := k8s.Create(t.Context(), newRun(tc.change))
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error = %v, want one about %q", err, tc.wantErr)
			}
		})
	}

	t.Run("spec and verdict are immutable", func(t *testing.T) {
		run := newRun(nil)
		if err := k8s.Create(t.Context(), run); err != nil {
			t.Fatal(err)
		}
		if run.Spec.ReleaseLease != ReleaseLeaseOnSuccess || run.Spec.TimeoutMinutes != 60 {
			t.Fatalf("defaults = %q, %d", run.Spec.ReleaseLease, run.Spec.TimeoutMinutes)
		}
		for _, phase := range []TestRunPhase{TestRunBooting, TestRunTesting, TestRunFailed} {
			run.Status.Phase = phase
			if err := k8s.Status().Update(t.Context(), run); err != nil {
				t.Fatalf("to %s: %v", phase, err)
			}
		}
		run.Status.Message = "still failed"
		if err := k8s.Status().Update(t.Context(), run); err != nil {
			t.Fatalf("updating a finished run's message: %v", err)
		}
		run.Status.Phase = TestRunPassed
		if err := k8s.Status().Update(t.Context(), run); err == nil || !strings.Contains(err.Error(), "keeps its verdict") {
			t.Fatalf("Failed to Passed: error = %v", err)
		}
		if err := k8s.Get(t.Context(), client.ObjectKeyFromObject(run), run); err != nil {
			t.Fatal(err)
		}
		run.Spec.Target = "other"
		if err := k8s.Update(t.Context(), run); err == nil || !strings.Contains(err.Error(), "spec is immutable") {
			t.Fatalf("changing the spec: error = %v", err)
		}
	})
}
