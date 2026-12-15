package caibcommon

import (
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

func TestResolveAIBImage(t *testing.T) {
	const (
		flagImage   = "quay.io/custom/aib:v1"
		configImage = "quay.io/cluster/aib:v2"
	)

	tests := []struct {
		name          string
		flagValue     string
		configImage   string
		wantImageUsed string
	}{
		{
			name:          "explicit flag takes precedence over operator config",
			flagValue:     flagImage,
			configImage:   configImage,
			wantImageUsed: flagImage,
		},
		{
			name:          "operator config used when flag is unset",
			configImage:   configImage,
			wantImageUsed: configImage,
		},
		{
			name:          "flag value with surrounding whitespace is trimmed",
			flagValue:     "  " + flagImage + "  ",
			configImage:   configImage,
			wantImageUsed: flagImage,
		},
		{
			name:          "built-in default used when flag and config are unset",
			wantImageUsed: automotivev1alpha1.DefaultAutomotiveImageBuilderImage,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveAIBImage(tc.flagValue, tc.configImage); got != tc.wantImageUsed {
				t.Errorf("ResolveAIBImage(%q, %q) = %q, want %q", tc.flagValue, tc.configImage, got, tc.wantImageUsed)
			}
		})
	}
}
