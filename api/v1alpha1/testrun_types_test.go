package v1alpha1

import (
	"strings"
	"testing"
)

func TestMustReleaseLease(t *testing.T) {
	// want has the answer per policy: Always, OnSuccess, Never.
	for _, tc := range []struct {
		phase    TestRunPhase
		exporter string
		want     [3]bool
	}{
		{TestRunPassed, "board-1", [3]bool{true, true, false}},
		{TestRunFailed, "board-1", [3]bool{true, false, false}},
		{TestRunError, "board-1", [3]bool{true, true, false}},
		{TestRunError, "", [3]bool{true, true, true}},
		{TestRunCancelled, "board-1", [3]bool{true, true, true}},
		{TestRunCancelled, "", [3]bool{true, true, true}},
	} {
		for i, policy := range []LeaseReleasePolicy{ReleaseLeaseAlways, ReleaseLeaseOnSuccess, ReleaseLeaseNever} {
			for state, want := range map[TestRunLeaseState]bool{
				TestRunLeaseHeld:          tc.want[i],
				TestRunLeaseReleasing:     true,
				TestRunLeaseReleased:      false,
				TestRunLeaseReleaseFailed: false,
			} {
				run := &TestRun{
					Spec:   TestRunSpec{ReleaseLease: policy},
					Status: TestRunStatus{Phase: tc.phase, Exporter: tc.exporter, Lease: &TestRunLease{ID: "lease", State: state}},
				}
				if got := run.MustReleaseLease(); got != want {
					t.Errorf("%s on %q, policy %s, lease %s: release = %v, want %v", tc.phase, tc.exporter, policy, state, got, want)
				}
			}
		}
	}
	if (&TestRun{Status: TestRunStatus{Phase: TestRunPassed}}).MustReleaseLease() {
		t.Error("a run that created no lease must not release one")
	}
}

func TestValidateTestSuite(t *testing.T) {
	git := func(change func(*TestSuiteGit)) *TestSuite {
		source := &TestSuiteGit{URL: "https://example.com/org/tests", Revision: "v1.4", Path: "smoke"}
		change(source)
		return &TestSuite{Command: []string{"pytest"}, Git: source}
	}
	for _, tc := range []struct {
		name    string
		suite   *TestSuite
		wantErr string
	}{
		{name: "no suite"},
		{name: "command alone", suite: &TestSuite{Command: []string{"true"}}},
		{name: "repository", suite: git(func(*TestSuiteGit) {})},
		{name: "repository root at HEAD", suite: git(func(g *TestSuiteGit) { g.Path, g.Revision = "", "" })},
		{name: "SSH", suite: git(func(g *TestSuiteGit) { g.URL = "git@example.com:org/tests" }), wantErr: "HTTPS"},
		{name: "token in the URL", suite: git(func(g *TestSuiteGit) { g.URL = "https://me:token@example.com/org/tests" }), wantErr: "HTTPS"},
		{name: "abbreviated commit", suite: git(func(g *TestSuiteGit) { g.Revision = "4f2c1d7" }), wantErr: "full commit ID"},
		{name: "revision that reads as an option", suite: git(func(g *TestSuiteGit) { g.Revision = "--upload-pack=x" }), wantErr: "revision"},
		{name: "path outside the repository", suite: git(func(g *TestSuiteGit) { g.Path = "../other" }), wantErr: "path"},
		{name: "absolute path", suite: git(func(g *TestSuiteGit) { g.Path = "/etc" }), wantErr: "path"},
		{name: "bad Secret name", suite: git(func(g *TestSuiteGit) { g.CredentialsSecretRef = "Not A Name" }), wantErr: "Secret name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTestSuite(tc.suite)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error = %v, want one about %q", err, tc.wantErr)
			}
		})
	}
}
