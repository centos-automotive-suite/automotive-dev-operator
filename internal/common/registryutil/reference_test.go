package registryutil

import (
	"strings"
	"testing"
)

func TestParseImageReferenceDropsTheTagNextToADigest(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name, ref string
		want      string
	}{
		{name: "tag and digest keeps the digest", ref: "quay.io/org/img:tag@" + digest, want: "quay.io/org/img@" + digest},
		{name: "registry port", ref: "registry.example:5000/ns/img:tag@" + digest, want: "registry.example:5000/ns/img@" + digest},
		{name: "digest only is unchanged", ref: "quay.io/org/img@" + digest, want: "quay.io/org/img@" + digest},
		{name: "tag only is unchanged", ref: "quay.io/org/img:tag", want: "quay.io/org/img:tag"},
		{name: "no tag defaults to latest", ref: "quay.io/org/img", want: "quay.io/org/img:latest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseImageReference(tc.ref)
			if err != nil {
				t.Fatal(err)
			}
			if got := parsed.DockerReference().String(); got != tc.want {
				t.Fatalf("reference = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseImageReferenceRejectsAnInvalidReference(t *testing.T) {
	_, err := ParseImageReference("NOT A REFERENCE")
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("error = %v, want an invalid-reference error", err)
	}
}
