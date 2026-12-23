package buildcmd

import (
	"strings"
	"testing"

	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
)

// The manual flash guidance names the exporter a build targeted, also when
// that exporter is all there is to show.
func TestDisplayFlashInstructionsShowsTheNamedExporter(t *testing.T) {
	const disk = "registry.example/disk:1"
	for _, tc := range []struct {
		name    string
		info    *buildcontract.JumpstarterInfo
		want    []string
		notWant []string
	}{
		{
			name: "name only",
			info: &buildcontract.JumpstarterInfo{Available: true, ExporterName: "rpi-5"},
			want: []string{"Exporter name:", "rpi-5"}, notWant: []string{"Exporter selector:"},
		},
		{
			name: "name with the mapping's selector and command",
			info: &buildcontract.JumpstarterInfo{
				Available: true, ExporterName: "rpi-5", ExporterSelector: "model=board", FlashCmd: "j storage flash {image_uri}",
			},
			want: []string{"Exporter name:", "rpi-5", "Exporter selector:", "model=board", "j storage flash " + disk},
		},
		{
			name: "selector only", info: &buildcontract.JumpstarterInfo{Available: true, ExporterSelector: "board=rpi"},
			want: []string{"Exporter selector:", "board=rpi"}, notWant: []string{"Exporter name:"},
		},
		{name: "nothing to show", info: &buildcontract.JumpstarterInfo{Available: true}, notWant: []string{"Jumpstarter is available"}},
		{
			name: "jumpstarter unavailable", info: &buildcontract.JumpstarterInfo{ExporterName: "rpi-5"},
			notWant: []string{"Jumpstarter is available", "rpi-5"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(newTestOpts())
			st := &buildcontract.BuildResponse{Jumpstarter: tc.info, DiskImage: disk}

			out := captureStdout(t, func() { h.displayFlashInstructions(st, false) })

			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(out, notWant) {
					t.Errorf("output contains %q:\n%s", notWant, out)
				}
			}
		})
	}
}

// --flash looks the target up in the operator's mappings unless the device is
// already named; a blank name is not a name.
func TestFlashNeedsMapping(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		afterBuild                     bool
		exporterSelector, exporterName string
		want                           bool
	}{
		{name: "no flash", afterBuild: false, want: false},
		{name: "flash alone", afterBuild: true, want: true},
		{name: "exporter selector", afterBuild: true, exporterSelector: "board=rpi", want: false},
		{name: "exporter name", afterBuild: true, exporterName: "rpi-5", want: false},
		{name: "blank exporter name", afterBuild: true, exporterName: "   ", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := newTestOpts()
			opts.Flash.AfterBuild = tc.afterBuild
			opts.Flash.ExporterSelector = tc.exporterSelector
			opts.Flash.ExporterName = tc.exporterName

			if got := NewHandler(opts).flashNeedsMapping(); got != tc.want {
				t.Fatalf("flashNeedsMapping() = %t, want %t", got, tc.want)
			}
		})
	}
}
