package imagebuild

import (
	"context"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The build step reports what osbuild did with the seed; the status keeps
// which seed it was. A report the controller cannot read leaves the build
// marked as offered rather than guessing.
func TestSeedOutcomeFromBuildTask(t *testing.T) {
	image := tasks.DefaultInternalRegistryURL + "/builds/" + tasks.SeedStreamName + "@sha256:" + strings.Repeat("b", 64)
	offered := automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedOffered}
	miss := "the seed holds no build root for this build's manifest"
	for _, tc := range []struct {
		name, timing string
		want         automotivev1alpha1.BuildSeedStatus
	}{
		{"hit", `{"setup_s":9,"build_s":70,"seed":{"result":"Hit"}}`,
			automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedHit}},
		{"miss", `{"seed":{"result":"Miss","message":"` + miss + `"}}`,
			automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedMiss, Message: miss}},
		{"rejected", `{"seed":{"result":"Rejected","message":"seed was built by osbuild-192-1.el10.x86_64"}}`,
			automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedRejected, Message: "seed was built by osbuild-192-1.el10.x86_64"}},
		{"long message", `{"seed":{"result":"Miss","message":"` + strings.Repeat("m", 2000) + `"}}`,
			automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedMiss, Message: strings.Repeat("m", 1024)}},
		{"unknown result", `{"seed":{"result":"Bogus"}}`, offered},
		{"no report", `{"setup_s":9}`, offered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			ib.Spec.Flash = nil
			ib.Status.Seed = new(offered)
			build := resultTask("build-image", "Succeeded", map[string]string{"build-timing": tc.timing})
			pr := resultPipeline(ib, "Succeeded", build)
			r := newTestReconciler(ib, pr, build)
			if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
				t.Fatal(err)
			}
			if ib.Status.Seed == nil || *ib.Status.Seed != tc.want {
				t.Fatalf("seed = %+v, want %+v", ib.Status.Seed, tc.want)
			}
		})
	}
}

// A build records the digest of the seed it published, so a later build's
// seed can be traced to the builds that made it.
func TestPublishedSeedFromBuildTask(t *testing.T) {
	published := tasks.DefaultInternalRegistryURL + "/builds/" + tasks.SeedStreamName + "@sha256:" + strings.Repeat("d", 64)
	ib := terminalBuild()
	ib.Spec.Flash = nil
	build := resultTask("build-image", "Succeeded", map[string]string{"build-timing": `{"setup_s":1,"published_seed":"` + published + `"}`})
	pr := resultPipeline(ib, "Succeeded", build)
	r := newTestReconciler(ib, pr, build)
	if _, err := r.checkBuildProgress(context.Background(), ib); err != nil {
		t.Fatal(err)
	}
	if ib.Status.PublishedSeed != published || ib.Status.Seed != nil {
		t.Fatalf("publishedSeed = %q, seed = %+v, want %q and no seed", ib.Status.PublishedSeed, ib.Status.Seed, published)
	}
}

var testAIBImage = "quay.io/example/aib@sha256:" + strings.Repeat("a", 64)

func seedTestBuild() *automotivev1alpha1.ImageBuild {
	build := planTestBuild()
	build.Spec.AIB.Image = testAIBImage
	return build
}

func seedStream(namespace string, tags map[string]string) *unstructured.Unstructured {
	stream := &unstructured.Unstructured{Object: map[string]any{}}
	stream.SetGroupVersionKind(schema.GroupVersionKind{Group: "image.openshift.io", Version: "v1", Kind: "ImageStream"})
	stream.SetName(tasks.SeedStreamName)
	stream.SetNamespace(namespace)
	var statusTags []any
	for tag, image := range tags {
		statusTags = append(statusTags, map[string]any{"tag": tag, "items": []any{map[string]any{"image": image}}})
	}
	if statusTags != nil {
		stream.Object["status"] = map[string]any{"tags": statusTags}
	}
	return stream
}

// A build a seed applies to is offered the seed published for its tag,
// pinned by digest, and publishes to that tag if the seed lacks its build
// root. A build whose tag has no seed says so in its status and publishes the
// first. Build pods may push to an ImageStream but not create one, so the
// controller creates the stream.
func TestResolveSeed(t *testing.T) {
	build := seedTestBuild()
	tag := seed.Tag(&build.Spec)
	digest := "sha256:" + strings.Repeat("b", 64)
	unavailable := &automotivev1alpha1.BuildSeedStatus{Tag: tag, Result: automotivev1alpha1.SeedUnavailable}
	for _, tc := range []struct {
		name    string
		objects []client.Object
		want    *automotivev1alpha1.BuildSeedStatus
	}{
		{name: "published", objects: []client.Object{seedStream(build.Namespace, map[string]string{tag: digest, "other": "sha256:" + strings.Repeat("c", 64)})},
			want: &automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: tasks.DefaultInternalRegistryURL + "/" + build.Namespace + "/" + tasks.SeedStreamName + "@" + digest, Result: automotivev1alpha1.SeedOffered}},
		{name: "another tag published", objects: []client.Object{seedStream(build.Namespace, map[string]string{"other": digest})}, want: unavailable},
		{name: "no stream", want: unavailable},
		{name: "stream in another namespace", objects: []client.Object{seedStream("elsewhere", map[string]string{tag: digest})}, want: unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := newTestSchemeWithImageStream()
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.objects...).Build()
			r := &ImageBuildReconciler{Client: c, Scheme: scheme, Log: ctrl.Log.WithName("test")}
			got, err := r.resolveSeed(context.Background(), build, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || *got != *tc.want {
				t.Fatalf("seed = %+v, want %+v", got, tc.want)
			}
			if err := c.Get(context.Background(), types.NamespacedName{Namespace: build.Namespace, Name: tasks.SeedStreamName}, seedStream("", nil)); err != nil {
				t.Fatalf("seed stream: %v", err)
			}
		})
	}
}

// A build a seed does not apply to, a build while the OperatorConfig turns the
// shared build cache off, and a build on a cluster without the ImageStream API
// have no seed: they are neither offered one nor publish one.
func TestResolveSeedSkipsOtherBuilds(t *testing.T) {
	disk := seedTestBuild()
	disk.Spec.AIB.Mode = "disk"
	scheme := newTestSchemeWithImageStream()
	noAPI := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "image.openshift.io", Kind: "ImageStream"}}
		},
	}).Build()
	for _, tc := range []struct {
		name   string
		build  *automotivev1alpha1.ImageBuild
		config *automotivev1alpha1.OSBuildsConfig
		client client.Client
	}{
		{name: "disk build", build: disk, client: fake.NewClientBuilder().WithScheme(scheme).Build()},
		{name: "cache turned off", build: seedTestBuild(), client: fake.NewClientBuilder().WithScheme(scheme).Build(),
			config: &automotivev1alpha1.OSBuildsConfig{SharedBuildCache: &automotivev1alpha1.SharedBuildCacheConfig{Enabled: false}}},
		{name: "no ImageStream API", build: seedTestBuild(), client: noAPI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &ImageBuildReconciler{Client: tc.client, Scheme: scheme, Log: ctrl.Log.WithName("test")}
			got, err := r.resolveSeed(context.Background(), tc.build, tc.config)
			if err != nil {
				t.Fatal(err)
			}
			if got != nil {
				t.Fatalf("seed = %+v, want none", got)
			}
		})
	}
}

// A build that may publish learns the repositories the OperatorConfig
// shares, which count as the distro's; a build without a seed publishes
// nothing and gets none.
func TestPipelineRunPassesTheSharedRepositories(t *testing.T) {
	build := seedTestBuild()
	config := &automotivev1alpha1.OperatorConfig{Spec: automotivev1alpha1.OperatorConfigSpec{OSBuilds: &automotivev1alpha1.OSBuildsConfig{
		SharedBuildCache: &automotivev1alpha1.SharedBuildCacheConfig{Enabled: true, Repositories: []string{"https://mirror.example.com/autosd/", "https://other.example.com"}},
	}}}
	for _, tc := range []struct {
		name string
		seed *automotivev1alpha1.BuildSeedStatus
		want string
	}{
		{name: "publishing", seed: &automotivev1alpha1.BuildSeedStatus{Tag: "t", Result: automotivev1alpha1.SeedUnavailable},
			want: "https://mirror.example.com/autosd/ https://other.example.com"},
		{name: "no seed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, err := newPipelineRun(pipelineRunInputs{
				build: build, operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config), exportFormat: "qcow2", seed: tc.seed,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := planParamValues(run)["seed-repositories"]; got != tc.want {
				t.Fatalf("seed-repositories = %q, want %q", got, tc.want)
			}
		})
	}
}

// The build task alone mounts the seed, read-only and pinned by digest. A
// build without one gets an empty directory, so the Task stays the same.
func TestPipelineRunMountsTheOfferedSeed(t *testing.T) {
	build := seedTestBuild()
	repository := tasks.DefaultInternalRegistryURL + "/" + build.Namespace + "/" + tasks.SeedStreamName
	image := repository + "@sha256:" + strings.Repeat("b", 64)
	emptyDir := corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
	for _, tc := range []struct {
		name                 string
		seed                 *automotivev1alpha1.BuildSeedStatus
		wantRef, wantPublish string
		volume               corev1.VolumeSource
	}{
		{name: "offered", seed: &automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedOffered},
			wantRef: image, wantPublish: repository + ":t", volume: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: image, PullPolicy: corev1.PullIfNotPresent}}},
		{name: "unavailable", seed: &automotivev1alpha1.BuildSeedStatus{Tag: "t", Result: automotivev1alpha1.SeedUnavailable}, wantPublish: repository + ":t", volume: emptyDir},
		{name: "none", volume: emptyDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &automotivev1alpha1.OperatorConfig{}
			run, err := newPipelineRun(pipelineRunInputs{
				build: build, operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config), exportFormat: "qcow2", seed: tc.seed,
			})
			if err != nil {
				t.Fatal(err)
			}
			params := planParamValues(run)
			if params["seed-ref"] != tc.wantRef || params["seed-publish-ref"] != tc.wantPublish {
				t.Errorf("seed-ref = %q, seed-publish-ref = %q, want %q and %q", params["seed-ref"], params["seed-publish-ref"], tc.wantRef, tc.wantPublish)
			}
			specs := run.Spec.TaskRunSpecs
			if len(specs) != 1 || specs[0].PipelineTaskName != tasks.PipelineTaskBuildImage {
				t.Fatalf("taskRunSpecs = %+v, want one for %s", specs, tasks.PipelineTaskBuildImage)
			}
			var found *corev1.Volume
			for i, volume := range specs[0].PodTemplate.Volumes {
				if volume.Name == tasks.VolumeNameSeed {
					found = &specs[0].PodTemplate.Volumes[i]
				}
			}
			if found == nil || found.VolumeSource.String() != tc.volume.String() {
				t.Fatalf("seed volume = %+v, want %s", found, tc.volume.String())
			}
			for _, volume := range run.Spec.TaskRunTemplate.PodTemplate.Volumes {
				if volume.Name == tasks.VolumeNameSeed {
					t.Fatalf("every task gets the seed volume: %+v", volume)
				}
			}
		})
	}
}
