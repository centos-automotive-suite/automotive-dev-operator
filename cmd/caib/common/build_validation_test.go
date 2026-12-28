package caibcommon

import (
	"strings"
	"testing"
)

func TestValidateLeaseTags(t *testing.T) {
	tests := []struct {
		name    string
		tags    []string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid single tag",
			tags:    []string{"env=staging"},
			wantErr: false,
		},
		{
			name:    "valid multiple tags",
			tags:    []string{"env=staging", "team=platform"},
			wantErr: false,
		},
		{
			name:    "empty value is valid",
			tags:    []string{"key="},
			wantErr: false,
		},
		{
			name:    "value with equals sign is valid",
			tags:    []string{"key=val=ue"},
			wantErr: false,
		},
		{
			name:    "empty slice is valid",
			tags:    []string{},
			wantErr: false,
		},
		{
			name:    "missing equals sign",
			tags:    []string{"invalid"},
			wantErr: true,
			errMsg:  "must be in key=value format",
		},
		{
			name:    "contains comma",
			tags:    []string{"key=val,ue"},
			wantErr: true,
			errMsg:  "must not contain commas",
		},
		{
			name:    "empty key",
			tags:    []string{"=value"},
			wantErr: true,
			errMsg:  "has empty key",
		},
		{
			name:    "second tag invalid",
			tags:    []string{"good=tag", "bad"},
			wantErr: true,
			errMsg:  "must be in key=value format",
		},
		{
			name:    "whitespace-only key",
			tags:    []string{" =value"},
			wantErr: true,
			errMsg:  "has empty key",
		},
		{
			name:    "tab-only key",
			tags:    []string{"\t=value"},
			wantErr: true,
			errMsg:  "has empty key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateLeaseTags(tt.tags)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("error %q should contain %q", err.Error(), tt.errMsg)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// --exporter-name "$BOARD" with BOARD unset must not fall back to any board
// of the target's type.
func TestValidateExporterNameFlag(t *testing.T) {
	for _, tc := range []struct {
		name, exporterName string
		set, valid         bool
	}{
		{"not set", "", false, true},
		{"set to a name", "rpi-5", true, true},
		{"set but empty", "", true, false},
		{"set but blank", "  ", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateExporterNameFlag(tc.set, tc.exporterName)
			if (err == nil) != tc.valid {
				t.Fatalf("error = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}

func TestValidateFlashLeaseTarget(t *testing.T) {
	for _, tc := range []struct {
		name, leaseName, exporterName string
		valid                         bool
	}{
		{"neither", "", "", true},
		{"lease only", "lease-1", "", true},
		{"name only", "", "rpi-5", true},
		{"both", "lease-1", "rpi-5", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFlashLeaseTarget(tc.leaseName, tc.exporterName)
			if (err == nil) != tc.valid {
				t.Fatalf("error = %v, want valid=%t", err, tc.valid)
			}
			if err != nil && !strings.Contains(err.Error(), "cannot be used together") {
				t.Errorf("error %q does not explain the conflict", err)
			}
		})
	}
}

func TestValidateAndJoinLeaseTags(t *testing.T) {
	tests := []struct {
		name    string
		tags    *[]string
		want    string
		wantErr bool
	}{
		{
			name: "nil pointer",
			tags: nil,
			want: "",
		},
		{
			name: "empty slice",
			tags: &[]string{},
			want: "",
		},
		{
			name: "single tag",
			tags: &[]string{"env=staging"},
			want: "env=staging",
		},
		{
			name: "multiple tags joined",
			tags: &[]string{"env=staging", "team=platform"},
			want: "env=staging,team=platform",
		},
		{
			name:    "invalid tag propagates error",
			tags:    &[]string{"bad"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateAndJoinLeaseTags(tt.tags)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSanitizeBuildName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"simple", "simple"},
		{"simple_hello", "simple-hello"},
		{"UPPERCASE", "uppercase"},
		{"Mixed_Case_Name", "mixed-case-name"},
		{"multiple___underscores", "multiple-underscores"},
		{"dots.in.name", "dots-in-name"},
		{"spaces in name", "spaces-in-name"},
		{"special!@#chars", "special-chars"},
		{"-leading-hyphen", "leading-hyphen"},
		{"trailing-hyphen-", "trailing-hyphen"},
		{"-both-sides-", "both-sides"},
		{"123numeric", "123numeric"},
		{"a", "a"},
		{"already-valid-name", "already-valid-name"},
		{"under_score.and.dots", "under-score-and-dots"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := SanitizeBuildName(tt.input)
			if got != tt.want {
				t.Errorf("SanitizeBuildName(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
