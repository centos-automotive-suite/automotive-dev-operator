package v1alpha1

import "testing"

func TestResolveFlashTarget(t *testing.T) {
	config := &JumpstarterConfig{TargetMappings: map[string]JumpstarterTargetMapping{
		"board": {Selector: "model=board", FlashCmd: "j storage flash"},
	}}
	for _, tc := range []struct {
		name                  string
		config                *JumpstarterConfig
		target, selector, cmd string
		wantSelector, wantCmd string
	}{
		{name: "mapping supplies both", config: config, target: "board", wantSelector: "model=board", wantCmd: "j storage flash"},
		{name: "explicit selector wins", config: config, target: "board", selector: "board=rpi", wantSelector: "board=rpi", wantCmd: "j storage flash"},
		{name: "explicit command wins", config: config, target: "board", cmd: "custom", wantSelector: "model=board", wantCmd: "custom"},
		{name: "unmapped target keeps explicit values", config: config, target: "other", selector: "board=rpi", cmd: "custom", wantSelector: "board=rpi", wantCmd: "custom"},
		{name: "unmapped target resolves nothing", config: config, target: "other"},
		{name: "no target skips the mapping", config: config},
		{name: "nil config keeps explicit values", target: "board", selector: "board=rpi", cmd: "custom", wantSelector: "board=rpi", wantCmd: "custom"},
		{name: "nil config resolves nothing", target: "board"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selector, cmd := tc.config.ResolveFlashTarget(tc.target, tc.selector, tc.cmd)
			if selector != tc.wantSelector || cmd != tc.wantCmd {
				t.Fatalf("ResolveFlashTarget = (%q, %q), want (%q, %q)", selector, cmd, tc.wantSelector, tc.wantCmd)
			}
		})
	}
}
