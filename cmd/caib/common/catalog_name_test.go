package caibcommon

import "testing"

func TestIsCatalogName(t *testing.T) {
	tests := []struct {
		ref  string
		want bool
	}{
		{"qa-ebbr", true},
		{"bootc-matrix-test-qemu", true},
		{"quay.io/bzlotnik/qa:disk-ebbr", false},
		{"localhost:5000/foo:tag", false},
	}
	for _, tt := range tests {
		if got := IsCatalogName(tt.ref); got != tt.want {
			t.Errorf("IsCatalogName(%q) = %v, want %v", tt.ref, got, tt.want)
		}
	}
}
