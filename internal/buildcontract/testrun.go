package buildcontract

import (
	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

// LogStreamCompleted is the last line of a log stream that has everything.
const LogStreamCompleted = "[Log streaming completed]"

// TestRunRequest asks for an image to be tested on a board. Exactly one of
// ImageRef, CatalogImage and Build names the image.
type TestRunRequest struct {
	// Name is generated if omitted.
	Name string `json:"name,omitempty"`
	// ImageRef is an OCI reference to a disk image. A tag is resolved to the
	// digest it has now.
	ImageRef string `json:"imageRef,omitempty"`
	// CatalogImage is a CatalogImage resource name.
	CatalogImage string `json:"catalogImage,omitempty"`
	// Build is one of the requester's own builds.
	Build string `json:"build,omitempty"`
	// Target selects the board, flash command and boot check from the
	// OperatorConfig. It defaults to the target the image was built for.
	Target string `json:"target,omitempty"`
	// ExporterSelector selects the board instead of Target.
	ExporterSelector string `json:"exporterSelector,omitempty"`
	// FlashCmd replaces Target's flash command.
	FlashCmd string `json:"flashCmd,omitempty"`
	// SkipFlash tests what is already on LeaseName's board.
	SkipFlash bool `json:"skipFlash,omitempty"`
	// Suite runs after the boot check. Without one the run is the boot check alone.
	Suite *automotivev1alpha1.TestSuite `json:"suite,omitempty"`
	// TimeoutMinutes bounds the suite. The default is 60.
	TimeoutMinutes int32 `json:"timeoutMinutes,omitempty"`
	// ClientConfig is the base64-encoded Jumpstarter client config file.
	ClientConfig string `json:"clientConfig"`
	// LeaseDuration is HH:MM:SS. The default is the OperatorConfig's lease
	// duration plus the limits of the boot check and the suite.
	LeaseDuration string `json:"leaseDuration,omitempty"`
	// LeaseName is an existing lease to use instead of creating one.
	LeaseName string `json:"leaseName,omitempty"`
	// LeaseTags are comma-separated key=value tags for a created lease.
	LeaseTags string `json:"leaseTags,omitempty"`
	// ReleaseLease is Always, OnSuccess (the default) or Never.
	ReleaseLease automotivev1alpha1.LeaseReleasePolicy `json:"releaseLease,omitempty"`
	// RegistryCredentials are for pulling a private image.
	RegistryCredentials *RegistryCredentials `json:"registryCredentials,omitempty"`
}

// TestRun is a test of one image on one board.
type TestRun struct {
	Name        string                          `json:"name"`
	Phase       automotivev1alpha1.TestRunPhase `json:"phase"`
	Message     string                          `json:"message,omitempty"`
	RequestedBy string                          `json:"requestedBy,omitempty"`
	// Image is the tested image's reference, pinned to a digest.
	Image string `json:"image"`
	// Build is the build the request named.
	Build     string                        `json:"build,omitempty"`
	Target    string                        `json:"target,omitempty"`
	SkipFlash bool                          `json:"skipFlash,omitempty"`
	Suite     *automotivev1alpha1.TestSuite `json:"suite,omitempty"`
	// Steps are the steps that the run has reached, in order.
	Steps []automotivev1alpha1.TestRunStep `json:"steps,omitempty"`
	// Exporter is the board the run used, known once the run has finished.
	Exporter string `json:"exporter,omitempty"`
	// Lease is the lease the run created.
	Lease          *automotivev1alpha1.TestRunLease        `json:"lease,omitempty"`
	SuiteCommit    string                                  `json:"suiteCommit,omitempty"`
	Measurements   *automotivev1alpha1.TestRunMeasurements `json:"measurements,omitempty"`
	TaskRunName    string                                  `json:"taskRunName,omitempty"`
	CreatedAt      string                                  `json:"createdAt"`
	StartTime      string                                  `json:"startTime,omitempty"`
	CompletionTime string                                  `json:"completionTime,omitempty"`
}
