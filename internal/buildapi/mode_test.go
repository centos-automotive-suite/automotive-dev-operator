package buildapi

import (
	"testing"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

func TestBuildRequestModes(t *testing.T) {
	for mode, valid := range map[buildcontract.Mode]bool{
		"": true, buildcontract.ModeBootc: true, buildcontract.ModePackage: true, buildcontract.ModeDisk: true,
		"image": false, "ostree": false,
	} {
		t.Run(string(mode), func(t *testing.T) {
			req := &buildcontract.BuildRequest{Name: "mode-test", Mode: mode}
			if err := applyBuildDefaults(req); (err == nil) != valid {
				t.Fatalf("applyBuildDefaults(%q) = %v", mode, err)
			}
		})
	}
}
