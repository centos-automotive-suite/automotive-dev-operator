package seed

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	imagev1 "github.com/openshift/api/image/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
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

func imageStreamScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(automotivev1alpha1.AddToScheme(s))
	utilruntime.Must(imagev1.Install(s))
	return s
}

// A pushed tag names its current image by digest.
func TestListPublished(t *testing.T) {
	stream := NewStream("builds")
	stream.Status.Tags = []imagev1.NamedTagEventList{
		{Tag: "autosd-amd64-traditional-12345678", Items: []imagev1.TagEvent{
			{Image: "sha256:" + strings.Repeat("b", 64)},
			{Image: "sha256:" + strings.Repeat("c", 64)},
		}},
		{Tag: "being-pushed"},
	}
	elsewhere := NewStream("elsewhere")
	c := fake.NewClientBuilder().WithScheme(imageStreamScheme()).WithObjects(stream, elsewhere).Build()
	published, err := ListPublished(context.Background(), c, "builds", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"autosd-amd64-traditional-12345678": tasks.DefaultInternalRegistryURL + "/builds/" + tasks.SeedStreamName + "@sha256:" + strings.Repeat("b", 64)}
	if !maps.Equal(published, want) {
		t.Fatalf("published = %v, want %v", published, want)
	}
	if none, err := ListPublished(context.Background(), c, "empty", time.Now(), 0); err != nil || len(none) != 0 {
		t.Errorf("a namespace without the stream: %v %v, want no seeds", none, err)
	}
	noAPI := fake.NewClientBuilder().WithScheme(imageStreamScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "image.openshift.io", Kind: "ImageStream"}}
		},
	}).Build()
	if _, err := ListPublished(context.Background(), noAPI, "builds", time.Now(), 0); !errors.Is(err, ErrNoImageStreams) {
		t.Errorf("without the ImageStream API: %v, want ErrNoImageStreams", err)
	}
}
