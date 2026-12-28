package v1alpha1

import (
	"slices"
	"testing"
	"time"
)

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

func TestGetSharedBuildCacheTTL(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    *OSBuildsConfig
		want      time.Duration
		wantError bool
	}{
		{"no osBuilds", nil, 30 * 24 * time.Hour, false},
		{"not configured", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{Enabled: true}}, 30 * 24 * time.Hour, false},
		{"expiry off", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{TTL: "0"}}, 0, false},
		{"custom", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{TTL: "168h"}}, 7 * 24 * time.Hour, false},
		{"negative", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{TTL: "-1h"}}, 0, true},
		{"invalid", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{TTL: "30 days"}}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.config.GetSharedBuildCacheTTL()
			if got != tc.want || (err != nil) != tc.wantError {
				t.Fatalf("got %s, %v; want %s, error=%v", got, err, tc.want, tc.wantError)
			}
		})
	}
}

func TestGetSharedBuildCacheRepositories(t *testing.T) {
	shared := []string{"https://mirror.example.com/autosd/"}
	for _, tc := range []struct {
		name   string
		config *OSBuildsConfig
		want   []string
	}{
		{"no osBuilds", nil, nil},
		{"not configured", &OSBuildsConfig{}, nil},
		{"shared", &OSBuildsConfig{SharedBuildCache: &SharedBuildCacheConfig{Enabled: true, Repositories: shared}}, shared},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.config.GetSharedBuildCacheRepositories(); !slices.Equal(got, tc.want) {
				t.Fatalf("GetSharedBuildCacheRepositories() = %v, want %v", got, tc.want)
			}
		})
	}
}
