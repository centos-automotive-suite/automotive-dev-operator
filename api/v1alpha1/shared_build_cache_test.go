package v1alpha1

import "testing"

// The shared build cache is on unless an OperatorConfig turns it off.
func TestSharedBuildCacheEnabled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config *OSBuildsConfig
		want   bool
	}{
		{"no osBuilds", nil, true},
		{"not configured", &OSBuildsConfig{}, true},
		{"on", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{Enabled: true}}, true},
		{"off", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{Enabled: false}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.config.SharedBuildCacheEnabled(); got != tc.want {
				t.Fatalf("SharedBuildCacheEnabled() = %t, want %t", got, tc.want)
			}
		})
	}
}
