package imagebuild

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	imagev1 "github.com/openshift/api/image/v1"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The build step reports what became of the build's seed: whether it held the
// build root and, unless it did, what the build did with its own. The status
// keeps which seed it was, so a later build's seed can be traced to the builds
// that made it. A result the controller does not know leaves the status as it
// was, because the API server would refuse the whole of it.
func TestSeedReportFromBuildTask(t *testing.T) {
	repository := tasks.DefaultInternalRegistryURL + "/builds/" + tasks.SeedStreamName
	image, published := repository+"@sha256:"+strings.Repeat("b", 64), repository+"@sha256:"+strings.Repeat("d", 64)
	const private = "the build root holds https://mine.example.com/mine-1-1.x86_64.rpm, from outside the repositories of the distro and target and the mirrors the OperatorConfig shares"
	seed := func(result automotivev1alpha1.SeedResult, publication *automotivev1alpha1.SeedPublication) *automotivev1alpha1.BuildSeedStatus {
		status := &automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: result, Publication: publication}
		if result == automotivev1alpha1.SeedUnavailable {
			status.Image = ""
		}
		return status
	}
	offered, unavailable := seed(automotivev1alpha1.SeedOffered, nil), seed(automotivev1alpha1.SeedUnavailable, nil)
	for _, tc := range []struct {
		name        string
		given, want *automotivev1alpha1.BuildSeedStatus
		report      string
	}{
		{name: "hit", given: offered, report: `{"result":"Hit"}`, want: seed(automotivev1alpha1.SeedHit, nil)},
		{name: "miss, published", given: offered, report: `{"result":"Miss","publication":{"result":"Published","image":"` + published + `"}}`,
			want: seed(automotivev1alpha1.SeedMiss, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPublished, Image: published})},
		{name: "no seed, published", given: unavailable, report: `{"publication":{"result":"Published","image":"` + published + `"}}`,
			want: seed(automotivev1alpha1.SeedUnavailable, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPublished, Image: published})},
		{name: "already published", given: unavailable, report: `{"publication":{"result":"AlreadyPublished"}}`,
			want: seed(automotivev1alpha1.SeedUnavailable, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedAlreadyPublished})},
		{name: "private", given: offered, report: `{"result":"Miss","publication":{"result":"Private","message":"` + private + `"}}`,
			want: seed(automotivev1alpha1.SeedMiss, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPrivate, Message: private})},
		{name: "failed", given: offered, report: `{"publication":{"result":"Failed","message":"KeyError: 'build'"}}`,
			want: seed(automotivev1alpha1.SeedOffered, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPublishFailed, Message: "KeyError: 'build'"})},
		{name: "seed unusable, published", given: seed(automotivev1alpha1.SeedUnusable, nil), report: `{"publication":{"result":"Published","image":"` + published + `"}}`,
			want: seed(automotivev1alpha1.SeedUnusable, &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPublished, Image: published})},
		{name: "unknown results", given: offered, report: `{"result":"Bogus","publication":{"result":"Bogus"}}`, want: offered},
		{name: "no report", given: offered, report: "null", want: offered},
		{name: "no seed to record it on", report: `{"publication":{"result":"AlreadyPublished"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ib := terminalBuild()
			ib.Spec.Flash = nil
			ib.Status.Seed = tc.given.DeepCopy()
			build := resultTask("build-image", "Succeeded", map[string]string{"build-timing": `{"setup_s":9,"build_s":70,"seed":` + tc.report + "}"})
			pr := resultPipeline(ib, "Succeeded", build)
			r := newTestReconciler(ib, pr, build)
			if _, err := r.handleBuildingState(context.Background(), ib); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ib.Status.Seed, tc.want) {
				t.Fatalf("seed = %+v, want %+v", ib.Status.Seed, tc.want)
			}
		})
	}
}

var testAIBImage = "quay.io/example/aib@sha256:" + strings.Repeat("a", 64)

func seedTestBuild() *automotivev1alpha1.ImageBuild {
	build := planTestBuild()
	build.Spec.AIB.Image = testAIBImage
	return build
}

// seedStream has each of tags name an image that was published just now. The
// history lists the image the tag named before that after it.
func seedStream(namespace string, tags map[string]string) *imagev1.ImageStream {
	stream := seed.NewStream(namespace)
	for tag, image := range tags {
		stream.Status.Tags = append(stream.Status.Tags, imagev1.NamedTagEventList{Tag: tag, Items: []imagev1.TagEvent{
			{Image: image, Created: metav1.Now()}, {Image: "sha256:" + strings.Repeat("0", 64)}}})
	}
	return stream
}

// A build a seed applies to is offered the seed published for its tag,
// pinned by digest, and publishes to that tag if the seed lacks its build
// root. A build whose tag has no seed says so in its status and publishes the
// first. Build pods may push to an ImageStream but not create one, so the
// controller creates the stream. A build that could not start with its seed is
// given no other, not even one published since.
func TestResolveSeed(t *testing.T) {
	build := seedTestBuild()
	tag := seed.Tag(&build.Spec)
	digest := "sha256:" + strings.Repeat("b", 64)
	unavailable := &automotivev1alpha1.BuildSeedStatus{Tag: tag, Result: automotivev1alpha1.SeedUnavailable}
	unusable := &automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: "registry/aib-seed@sha256:" + strings.Repeat("e", 64), Result: automotivev1alpha1.SeedUnusable}
	for _, tc := range []struct {
		name    string
		given   *automotivev1alpha1.BuildSeedStatus
		objects []client.Object
		want    *automotivev1alpha1.BuildSeedStatus
	}{
		{name: "unusable", given: unusable, objects: []client.Object{seedStream(build.Namespace, map[string]string{tag: digest})}, want: unusable},
		{name: "published", objects: []client.Object{seedStream(build.Namespace, map[string]string{tag: digest, "other": "sha256:" + strings.Repeat("c", 64)})},
			want: &automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: tasks.DefaultInternalRegistryURL + "/" + build.Namespace + "/" + tasks.SeedStreamName + "@" + digest, Result: automotivev1alpha1.SeedOffered}},
		{name: "another tag published", objects: []client.Object{seedStream(build.Namespace, map[string]string{"other": digest})}, want: unavailable},
		{name: "being published for the first time", objects: []client.Object{&imagev1.ImageStream{ObjectMeta: seed.NewStream(build.Namespace).ObjectMeta,
			Status: imagev1.ImageStreamStatus{Tags: []imagev1.NamedTagEventList{{Tag: tag}}}}}, want: unavailable},
		{name: "no stream", want: unavailable},
		{name: "stream in another namespace", objects: []client.Object{seedStream("elsewhere", map[string]string{tag: digest})}, want: unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := newTestSchemeWithTekton()
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.objects...).Build()
			r := &ImageBuildReconciler{Client: c, APIReader: c, Scheme: scheme, Log: ctrl.Log.WithName("test")}
			build := build.DeepCopy()
			build.Status.Seed = tc.given
			got := r.resolveSeed(context.Background(), build, nil)
			if got == nil || *got != *tc.want {
				t.Fatalf("seed = %+v, want %+v", got, tc.want)
			}
			if err := c.Get(context.Background(), types.NamespacedName{Namespace: build.Namespace, Name: tasks.SeedStreamName}, &imagev1.ImageStream{}); err != nil {
				t.Fatalf("seed stream: %v", err)
			}
		})
	}
}

// A tag expires a TTL after the last build published to it. A build is then not
// given its seed, which expiry is about to remove, so it makes its build root
// anew and publishes that.
func TestResolveSeedSkipsAnExpiredTag(t *testing.T) {
	const day = 24 * time.Hour
	build := seedTestBuild()
	tag := seed.Tag(&build.Spec)
	for _, tc := range []struct {
		name string
		ttl  string
		age  time.Duration
		want automotivev1alpha1.SeedResult
	}{
		{name: "published within the TTL", age: 29 * day, want: automotivev1alpha1.SeedOffered},
		{name: "published before that", age: 31 * day, want: automotivev1alpha1.SeedUnavailable},
		{name: "shorter TTL", ttl: "24h", age: 2 * day, want: automotivev1alpha1.SeedUnavailable},
		{name: "expiry off", ttl: "0", age: 400 * day, want: automotivev1alpha1.SeedOffered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := seedStream(build.Namespace, map[string]string{tag: "sha256:" + strings.Repeat("b", 64)})
			stream.Status.Tags[0].Items[0].Created = metav1.NewTime(time.Now().Add(-tc.age))
			scheme := newTestSchemeWithTekton()
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stream).Build()
			r := &ImageBuildReconciler{Client: c, APIReader: c, Scheme: scheme, Log: ctrl.Log.WithName("test")}
			got := r.resolveSeed(t.Context(), build, &automotivev1alpha1.OSBuildsConfig{
				SharedBuildCache: &automotivev1alpha1.SharedBuildCacheConfig{Enabled: true, TTL: tc.ttl}})
			if got == nil || got.Result != tc.want || (got.Image != "") != (tc.want == automotivev1alpha1.SeedOffered) {
				t.Fatalf("seed = %+v, want %s", got, tc.want)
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
	unusable := seedTestBuild()
	unusable.Status.Seed = &automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: "i", Result: automotivev1alpha1.SeedUnusable}
	off := &automotivev1alpha1.OSBuildsConfig{SharedBuildCache: &automotivev1alpha1.SharedBuildCacheConfig{Enabled: false}}
	scheme := newTestSchemeWithTekton()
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
		{name: "cache turned off", build: seedTestBuild(), client: fake.NewClientBuilder().WithScheme(scheme).Build(), config: off},
		{name: "cache turned off after the seed was unusable", build: unusable, client: fake.NewClientBuilder().WithScheme(scheme).Build(), config: off},
		{name: "no ImageStream API", build: seedTestBuild(), client: noAPI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &ImageBuildReconciler{Client: tc.client, APIReader: tc.client, Scheme: scheme, Log: ctrl.Log.WithName("test")}
			if got := r.resolveSeed(context.Background(), tc.build, tc.config); got != nil {
				t.Fatalf("seed = %+v, want none", got)
			}
		})
	}
}

// seedRunReconciler holds a build that is about to get its PipelineRun, with
// the OperatorConfig that takes.
func seedRunReconciler(build *automotivev1alpha1.ImageBuild, funcs interceptor.Funcs, objects ...client.Object) (*ImageBuildReconciler, *record.FakeRecorder) {
	config := &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: controllerutils.OperatorNamespace()},
		Spec:       automotivev1alpha1.OperatorConfigSpec{OSBuilds: &automotivev1alpha1.OSBuildsConfig{ClusterRegistryRoute: "registry.example"}},
	}
	scheme := newTestSchemeWithTekton()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objects, build, config)...).
		WithStatusSubresource(build).WithInterceptorFuncs(funcs).Build()
	recorder := record.NewFakeRecorder(10)
	return &ImageBuildReconciler{Client: c, APIReader: c, Scheme: scheme, Log: ctrl.Log.WithName("test"), Recorder: record.NewEventRecorderAdapter(recorder)}, recorder
}

// A PipelineRun can exist while the update that records it on the build is
// lost. Whoever finds the run, the next reconcile or a cancellation, records
// all of it: the seed it was given and its export format, not only its name.
func TestAdoptedPipelineRunIsRecordedWhole(t *testing.T) {
	tag := seed.Tag(&seedTestBuild().Spec)
	digest := "sha256:" + strings.Repeat("b", 64)
	image := tasks.DefaultInternalRegistryURL + "/builds/" + tasks.SeedStreamName + "@" + digest
	for _, tc := range []struct {
		name    string
		mode    string
		objects []client.Object
		want    *automotivev1alpha1.BuildSeedStatus
	}{
		{name: "offered a seed", mode: "package", objects: []client.Object{seedStream("builds", map[string]string{tag: digest})},
			want: &automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: image, Result: automotivev1alpha1.SeedOffered}},
		{name: "first of its tag", mode: "package", want: &automotivev1alpha1.BuildSeedStatus{Tag: tag, Result: automotivev1alpha1.SeedUnavailable}},
		{name: "no seed applies", mode: "disk"},
	} {
		for adopter, adopt := range map[string]func(*ImageBuildReconciler, context.Context, *automotivev1alpha1.ImageBuild) (ctrl.Result, error){
			"reconcile":    (*ImageBuildReconciler).handleBuildingState,
			"cancellation": (*ImageBuildReconciler).handleCancellation,
		} {
			t.Run(tc.name+"/"+adopter, func(t *testing.T) {
				build := seedTestBuild()
				build.Spec.AIB.Mode = tc.mode
				build.Spec.AIB.Manifest = "name: test\n"
				build.Status.Phase = phaseBuilding
				lost := false
				r, _ := seedRunReconciler(build, interceptor.Funcs{
					SubResourceUpdate: func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
						if !lost {
							lost = true
							return apierrors.NewConflict(schema.GroupResource{Resource: "imagebuilds"}, obj.GetName(), nil)
						}
						return c.SubResource(name).Update(ctx, obj, opts...)
					},
				}, tc.objects...)
				if err := r.createBuildPipelineRun(t.Context(), build.DeepCopy()); !apierrors.IsConflict(err) {
					t.Fatalf("creating the PipelineRun: %v, want its status update to conflict", err)
				}
				if _, err := adopt(r, t.Context(), build.DeepCopy()); err != nil {
					t.Fatal(err)
				}
				runs := &tektonv1.PipelineRunList{}
				if err := r.List(t.Context(), runs); err != nil || len(runs.Items) != 1 {
					t.Fatalf("PipelineRuns = %d, %v, want the one created first", len(runs.Items), err)
				}
				got := &automotivev1alpha1.ImageBuild{}
				if err := r.Get(t.Context(), client.ObjectKeyFromObject(build), got); err != nil {
					t.Fatal(err)
				}
				if got.Status.PipelineRunName != runs.Items[0].Name {
					t.Errorf("PipelineRunName = %q, want %q", got.Status.PipelineRunName, runs.Items[0].Name)
				}
				if !reflect.DeepEqual(got.Status.Seed, tc.want) {
					t.Errorf("seed = %+v, want %+v", got.Status.Seed, tc.want)
				}
				if want := planParamValues(&runs.Items[0])["export-format"]; want == "" || got.Status.ResolvedExportFormat != want {
					t.Errorf("ResolvedExportFormat = %q, want the run's %q", got.Status.ResolvedExportFormat, want)
				}
			})
		}
	}
}

// The shared build cache only makes builds faster: when its ImageStream cannot
// be read or created, or its TTL is no duration, the build runs without it and
// an event says why.
func TestBuildRunsWithoutAnUnreachableCache(t *testing.T) {
	streams := schema.GroupResource{Group: "image.openshift.io", Resource: "imagestreams"}
	for _, tc := range []struct {
		name  string
		funcs interceptor.Funcs
		ttl   string
		cause string
	}{
		{name: "unreadable", cause: "etcd is down", funcs: interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*imagev1.ImageStream); ok {
					return apierrors.NewServiceUnavailable("etcd is down")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}},
		{name: "over quota", cause: "exceeded quota", funcs: interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*imagev1.ImageStream); ok {
					return apierrors.NewForbidden(streams, obj.GetName(), errors.New("exceeded quota"))
				}
				return c.Create(ctx, obj, opts...)
			},
		}},
		// It matches the pattern of the CRD.
		{name: "TTL too long for a duration", ttl: "9999999h", cause: "invalid sharedBuildCache.ttl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := seedTestBuild()
			build.Spec.AIB.Manifest = "name: test\n"
			build.Status.Phase = phaseBuilding
			r, recorder := seedRunReconciler(build, tc.funcs)
			config := &automotivev1alpha1.OperatorConfig{}
			if err := r.Get(t.Context(), types.NamespacedName{Namespace: controllerutils.OperatorNamespace(), Name: "config"}, config); err != nil {
				t.Fatal(err)
			}
			config.Spec.OSBuilds.SharedBuildCache = &automotivev1alpha1.SharedBuildCacheConfig{Enabled: true, TTL: tc.ttl}
			if err := r.Update(t.Context(), config); err != nil {
				t.Fatal(err)
			}
			if err := r.createBuildPipelineRun(t.Context(), build); err != nil {
				t.Fatalf("the build did not start: %v", err)
			}
			runs := &tektonv1.PipelineRunList{}
			if err := r.List(t.Context(), runs); err != nil || len(runs.Items) != 1 {
				t.Fatalf("PipelineRuns = %d, %v, want 1", len(runs.Items), err)
			}
			if params := planParamValues(&runs.Items[0]); params["seed-ref"] != "" || params["seed-publish-ref"] != "" {
				t.Errorf("seed-ref = %q, seed-publish-ref = %q, want none", params["seed-ref"], params["seed-publish-ref"])
			}
			got := &automotivev1alpha1.ImageBuild{}
			if err := r.Get(t.Context(), client.ObjectKeyFromObject(build), got); err != nil {
				t.Fatal(err)
			}
			if got.Status.Seed != nil {
				t.Errorf("seed = %+v, want none", got.Status.Seed)
			}
			if event := <-recorder.Events; !strings.HasPrefix(event, "Warning SharedBuildCacheSkipped ") || !strings.Contains(event, tc.cause) {
				t.Errorf("event = %q, want a SharedBuildCacheSkipped warning naming %q", event, tc.cause)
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

// A build that may publish learns how long a tag lasts, in seconds, to tell by
// itself whether the tag has expired by then. A TTL below a second is not 0,
// which turns expiry off. A build without a seed needs no TTL, so an invalid
// one does not stop it.
func TestPipelineRunPassesTheCacheTTL(t *testing.T) {
	publishing := &automotivev1alpha1.BuildSeedStatus{Tag: "t", Result: automotivev1alpha1.SeedUnavailable}
	for _, tc := range []struct {
		name, ttl string
		seed      *automotivev1alpha1.BuildSeedStatus
		want      string
		wantErr   bool
	}{
		{name: "default", seed: publishing, want: "2592000"},
		{name: "set", ttl: "168h", seed: publishing, want: "604800"},
		{name: "below a second", ttl: "500ms", seed: publishing, want: "0.5"},
		{name: "expiry off", ttl: "0", seed: publishing, want: "0"},
		{name: "invalid", ttl: "30 days", seed: publishing, wantErr: true},
		{name: "no seed"},
		{name: "no seed, invalid", ttl: "30 days"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &automotivev1alpha1.OperatorConfig{Spec: automotivev1alpha1.OperatorConfigSpec{OSBuilds: &automotivev1alpha1.OSBuildsConfig{
				SharedBuildCache: &automotivev1alpha1.SharedBuildCacheConfig{Enabled: true, TTL: tc.ttl},
			}}}
			run, err := newPipelineRun(pipelineRunInputs{
				build: seedTestBuild(), operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config), exportFormat: "qcow2", seed: tc.seed,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("plan: %v, want an error: %t", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if got := planParamValues(run)["seed-ttl"]; got != tc.want {
				t.Fatalf("seed-ttl = %q, want %q", got, tc.want)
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
		{name: "unusable", seed: &automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: image, Result: automotivev1alpha1.SeedUnusable}, wantPublish: repository + ":t", volume: emptyDir},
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
