package seed

import (
	"regexp"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

func testBuild() *automotivev1alpha1.ImageBuildSpec {
	return &automotivev1alpha1.ImageBuildSpec{
		Architecture: "amd64",
		AIB: &automotivev1alpha1.AIBSpec{
			Distro: "autosd", Target: "qemu", Mode: "package", Manifest: "name: test\n",
			Image: "quay.io/example/aib@sha256:" + strings.Repeat("a", 64),
		},
	}
}

// A seed holds the build root osbuild made for one distro, architecture and
// kind of build with one AIB image, so its tag names those and nothing a
// build's manifest or target chooses. bootc builds run another build root
// than package builds.
func TestTag(t *testing.T) {
	tag := Tag(testBuild())
	if !regexp.MustCompile(`^autosd-amd64-traditional-[0-9a-f]{8}$`).MatchString(tag) {
		t.Fatalf("tag = %q, want autosd-amd64-traditional-<8 hex digits of the AIB image>", tag)
	}
	same := testBuild()
	same.Architecture = "x86_64"
	same.AIB.Target = "rpi4"
	same.AIB.Manifest = "name: other\n"
	if got := Tag(same); got != tag {
		t.Errorf("the architecture's spelling, the target or the manifest changed the tag: %q, want %q", got, tag)
	}
	bootc := testBuild()
	bootc.AIB.Mode = "bootc"
	if got := Tag(bootc); got != strings.Replace(tag, "-traditional-", "-bootc-", 1) {
		t.Errorf("bootc tag = %q, want %q with the bootc kind", got, tag)
	}
	other := testBuild()
	other.AIB.Image = "quay.io/example/aib:1.4"
	if got := Tag(other); got == tag {
		t.Errorf("another AIB image shares tag %q", got)
	}
	odd := testBuild()
	odd.AIB.Distro = "autosd/10"
	if got := Tag(odd); !strings.HasPrefix(got, "autosd_10-amd64-") {
		t.Errorf("tag = %q, want the distro reduced to tag characters", got)
	}
}

// Only a build that starts from an empty osbuild store and runs osbuild itself
// can use a seed. Secure and reproducible builds take no input their
// provenance does not record.
func TestApplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*automotivev1alpha1.ImageBuildSpec)
		want bool
	}{
		{"package build", func(*automotivev1alpha1.ImageBuildSpec) {}, true},
		{"bootc build", func(s *automotivev1alpha1.ImageBuildSpec) { s.AIB.Mode = "bootc" }, true},
		{"disk build", func(s *automotivev1alpha1.ImageBuildSpec) { s.AIB.Mode = "disk" }, false},
		{"lockfile-only build", func(s *automotivev1alpha1.ImageBuildSpec) { s.AIB.ResolveOnly = true }, false},
		{"workspace cache", func(s *automotivev1alpha1.ImageBuildSpec) { s.BuildCachePVC = "ws-cache" }, false},
		{"secure build", func(s *automotivev1alpha1.ImageBuildSpec) { s.SecureBuild = true }, false},
		{"reproducible build", func(s *automotivev1alpha1.ImageBuildSpec) { s.SecureBuild, s.Reproducible = true, true }, false},
		{"restored sources", func(s *automotivev1alpha1.ImageBuildSpec) { s.RestoreSourcesRef = "quay.io/example/os:1" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := testBuild()
			tc.edit(spec)
			if got := Applies(spec); got != tc.want {
				t.Fatalf("Applies = %t, want %t", got, tc.want)
			}
		})
	}
}
