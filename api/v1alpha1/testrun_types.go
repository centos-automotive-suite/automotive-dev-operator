package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestRunPhase is where a TestRun stands. Passed, Failed, Error and Cancelled
// are final.
// +kubebuilder:validation:Enum=Pending;WaitingForBoard;Flashing;Booting;Testing;Passed;Failed;Error;Cancelled
type TestRunPhase string

const (
	// TestRunPending means the run has not asked for a board yet.
	TestRunPending TestRunPhase = "Pending"
	// TestRunWaitingForBoard means the run's lease has no board yet.
	TestRunWaitingForBoard TestRunPhase = "WaitingForBoard"
	// TestRunFlashing means the image is being written to the board.
	TestRunFlashing TestRunPhase = "Flashing"
	// TestRunBooting means the boot check is in progress.
	TestRunBooting TestRunPhase = "Booting"
	// TestRunTesting means the suite is running.
	TestRunTesting TestRunPhase = "Testing"
	// TestRunPassed means the image booted and any suite passed.
	TestRunPassed TestRunPhase = "Passed"
	// TestRunFailed means the image misbehaved: it did not boot, or the suite
	// failed.
	TestRunFailed TestRunPhase = "Failed"
	// TestRunError means the run could not judge the image.
	TestRunError TestRunPhase = "Error"
	// TestRunCancelled means the requester stopped the run.
	TestRunCancelled TestRunPhase = "Cancelled"
)

// Finished reports whether the phase is final.
func (p TestRunPhase) Finished() bool {
	switch p {
	case TestRunPassed, TestRunFailed, TestRunError, TestRunCancelled:
		return true
	default:
		return false
	}
}

// LeaseReleasePolicy says when a TestRun releases the lease it created. A
// cancelled run, and one that never got a board, release it whatever the policy.
// +kubebuilder:validation:Enum=Always;OnSuccess;Never
type LeaseReleasePolicy string

const (
	// ReleaseLeaseAlways releases the lease whatever the verdict.
	ReleaseLeaseAlways LeaseReleasePolicy = "Always"
	// ReleaseLeaseOnSuccess keeps the board only when the image Failed, so that
	// it can be debugged there.
	ReleaseLeaseOnSuccess LeaseReleasePolicy = "OnSuccess"
	// ReleaseLeaseNever keeps the board until the lease expires.
	ReleaseLeaseNever LeaseReleasePolicy = "Never"
)

// DefaultTestRunTimeoutMinutes is the default of TestRunSpec.TimeoutMinutes.
const DefaultTestRunTimeoutMinutes int32 = 60

// TestRunSpec describes one test of one image on one board.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a TestRun's spec is immutable"
// +kubebuilder:validation:XValidation:rule="has(self.target) || has(self.jumpstarter.exporterSelector)",message="target or jumpstarter.exporterSelector is required"
// +kubebuilder:validation:XValidation:rule="has(self.jumpstarter.clientConfigSecretRef)",message="jumpstarter.clientConfigSecretRef is required"
// +kubebuilder:validation:XValidation:rule="!has(self.skipFlash) || !self.skipFlash || has(self.jumpstarter.leaseName)",message="skipFlash requires jumpstarter.leaseName"
type TestRunSpec struct {
	// Image is the disk image under test.
	Image TestRunImage `json:"image"`

	// Target is the build target the image is for. Its entry in the
	// OperatorConfig's jumpstarter.targetMappings gives the exporter selector,
	// the flash command and the boot check settings.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Target string `json:"target,omitempty"`

	// Suite runs after the boot check. Without one the run is the boot check alone.
	// +optional
	Suite *TestSuite `json:"suite,omitempty"`

	// Jumpstarter says how to get a board and flash it.
	Jumpstarter FlashSpec `json:"jumpstarter"`

	// SkipFlash tests what is already on the board of jumpstarter.leaseName. The
	// run cannot tell which image that is, so its verdict proves nothing about
	// image.
	// +optional
	SkipFlash bool `json:"skipFlash,omitempty"`

	// ReleaseLease says when to release the lease the run created. A lease named
	// in jumpstarter.leaseName is never released.
	// +kubebuilder:default=OnSuccess
	// +optional
	ReleaseLease LeaseReleasePolicy `json:"releaseLease,omitempty"`

	// TimeoutMinutes bounds the suite. Waiting for a board, flashing and booting
	// have their own limits.
	// +kubebuilder:default=60
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1440
	// +optional
	TimeoutMinutes int32 `json:"timeoutMinutes,omitempty"`
}

// TestRunImage is the disk image a TestRun judges.
type TestRunImage struct {
	// Ref is the image's OCI reference, pinned to a digest so that a verdict
	// belongs to one image.
	// +kubebuilder:validation:Pattern=`^[^\s@]+@sha256:[a-f0-9]{64}$`
	// +kubebuilder:validation:MaxLength=2048
	Ref string `json:"ref"`

	// PullSecretRef names a Secret with the username and password that the
	// exporter pulls the image with.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	PullSecretRef string `json:"pullSecretRef,omitempty"`
}

// TestSuite is a command that judges the image on the leased board. It runs in
// jmp shell. Exit code 0 is a pass, 125 means it could not test the image, and
// any other code is a failure.
type TestSuite struct {
	// Git holds the suite's files. Without it the command starts in an empty
	// directory.
	// +optional
	Git *TestSuiteGit `json:"git,omitempty"`

	// Command is run as it is, without a shell.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +listType=atomic
	Command []string `json:"command"`
}

// TestSuiteGit selects a directory of one repository commit.
type TestSuiteGit struct {
	// +kubebuilder:validation:Pattern=`^https://[^\s@?#]+$`
	// +kubebuilder:validation:MaxLength=2048
	URL string `json:"url"`

	// Revision is a branch, tag or commit. Empty selects the remote HEAD.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Revision string `json:"revision,omitempty"`

	// Path is the suite's directory, relative to the repository root.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Path string `json:"path,omitempty"`

	// CredentialsSecretRef references a kubernetes.io/basic-auth Secret.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	CredentialsSecretRef string `json:"credentialsSecretRef,omitempty"`
}

// TestRunLeaseState is what became of a lease a TestRun created.
// +kubebuilder:validation:Enum=Held;Releasing;Released;ReleaseFailed
type TestRunLeaseState string

const (
	// TestRunLeaseHeld means the run has not released the lease. After the run
	// has finished, the lease holds its board until it expires.
	TestRunLeaseHeld TestRunLeaseState = "Held"
	// TestRunLeaseReleasing means the release is in progress.
	TestRunLeaseReleasing TestRunLeaseState = "Releasing"
	// TestRunLeaseReleased means the board is free again.
	TestRunLeaseReleased TestRunLeaseState = "Released"
	// TestRunLeaseReleaseFailed means the lease holds its board until it expires.
	TestRunLeaseReleaseFailed TestRunLeaseState = "ReleaseFailed"
)

// TestRunLease is a lease a TestRun created.
type TestRunLease struct {
	// ID is the lease's name in Jumpstarter.
	ID    string            `json:"id"`
	State TestRunLeaseState `json:"state"`
	// Message says why a release failed.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Message string `json:"message,omitempty"`
}

// TestRunStep is a step that a TestRun has reached.
type TestRunStep struct {
	// Name is clone (fetching the suite), lease (waiting for a board), flash,
	// boot or suite.
	Name string `json:"name"`

	StartTime metav1.Time `json:"startTime"`

	// CompletionTime is unset while the step is running.
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
}

// TestRunMeasurements are what a run measured on the board.
type TestRunMeasurements struct {
	// BootMillis is the time from power-on to the target's ready pattern. It
	// compares only between runs on the same target.
	// +optional
	BootMillis *int64 `json:"bootMillis,omitempty"`
}

// TestRunStatus is the observed state of a TestRun.
type TestRunStatus struct {
	// Phase is where the run stands. A final phase never changes.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf || !(oldSelf in ['Passed', 'Failed', 'Error', 'Cancelled'])",message="a finished TestRun keeps its verdict"
	// +optional
	Phase TestRunPhase `json:"phase,omitempty"`

	// Message explains the phase.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Message string `json:"message,omitempty"`

	// Steps are the steps that the run has reached, in order. A step that the run
	// does not need, or did not get to, is left out.
	// +listType=atomic
	// +optional
	Steps []TestRunStep `json:"steps,omitempty"`

	// TaskRunName is the Tekton TaskRun that runs the test.
	// +optional
	TaskRunName string `json:"taskRunName,omitempty"`

	// Exporter is the board the run used. It is known once the run has finished.
	// +optional
	Exporter string `json:"exporter,omitempty"`

	// Lease is the lease the run created. It is unset when the run uses
	// jumpstarter.leaseName.
	// +optional
	Lease *TestRunLease `json:"lease,omitempty"`

	// SuiteCommit is the commit the suite's files came from.
	// +optional
	SuiteCommit string `json:"suiteCommit,omitempty"`

	// +optional
	Measurements *TestRunMeasurements `json:"measurements,omitempty"`

	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`

	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.target`
// +kubebuilder:printcolumn:name="Exporter",type=string,JSONPath=`.status.exporter`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// TestRun boots an image on a board, runs a suite against it and records
// whether the image works.
type TestRun struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TestRunSpec   `json:"spec"`
	Status TestRunStatus `json:"status,omitempty"`
}

// MustReleaseLease reports whether a finished run has a lease to release, or a
// release to see through. Until then its Jumpstarter client Secret is in use.
func (r *TestRun) MustReleaseLease() bool {
	lease := r.Status.Lease
	if lease == nil {
		return false
	}
	switch lease.State {
	case TestRunLeaseReleasing:
		return true
	case TestRunLeaseReleased, TestRunLeaseReleaseFailed:
		return false
	}
	if r.Status.Phase == TestRunCancelled || r.Status.Exporter == "" {
		return true
	}
	switch r.Spec.ReleaseLease {
	case ReleaseLeaseNever:
		return false
	case ReleaseLeaseOnSuccess:
		return r.Status.Phase != TestRunFailed
	default:
		return true
	}
}

// +kubebuilder:object:root=true

// TestRunList contains a list of TestRun
type TestRunList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TestRun `json:"items"`
}

func init() {
	SchemeBuilder.Register(&TestRun{}, &TestRunList{})
}
