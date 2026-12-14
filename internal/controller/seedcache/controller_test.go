package seedcache

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	automotivev1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	imagev1 "github.com/openshift/api/image/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var testNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const testNamespace = "test"

func daysAgo(days int) time.Time { return testNow.Add(-time.Duration(days) * 24 * time.Hour) }

// seedStream has a tag per entry of published, its image pushed at that time,
// and records lastUsed as the controller would have.
func seedStream(published, lastUsed map[string]time.Time) *imagev1.ImageStream {
	stream := &imagev1.ImageStream{ObjectMeta: metav1.ObjectMeta{Name: tasks.SeedStreamName, Namespace: testNamespace}}
	for _, tag := range slices.Sorted(maps.Keys(published)) {
		stream.Status.Tags = append(stream.Status.Tags, imagev1.NamedTagEventList{Tag: tag, Items: []imagev1.TagEvent{
			{Image: "sha256:" + strings.Repeat("a", 64), Created: metav1.NewTime(published[tag])},
		}})
	}
	if lastUsed != nil {
		value, err := json.Marshal(lastUsed)
		if err != nil {
			panic(err)
		}
		stream.Annotations = map[string]string{seed.LastUsedAnnotation: string(value)}
	}
	return stream
}

// seededBuild is a build that was offered tag, finished at completed unless
// its phase is not terminal.
func seededBuild(name, tag, phase string, completed time.Time) *automotivev1.ImageBuild {
	build := &automotivev1.ImageBuild{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Status: automotivev1.ImageBuildStatus{Phase: phase, Seed: &automotivev1.BuildSeedStatus{Tag: tag, Result: automotivev1.SeedHit}}}
	if automotivev1.IsTerminalBuildPhase(phase) {
		stamp := metav1.NewTime(completed)
		build.Status.CompletionTime = &stamp
	}
	return build
}

func testConfig(ttl string) *automotivev1.OperatorConfig {
	return &automotivev1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: testNamespace},
		Spec: automotivev1.OperatorConfigSpec{OSBuilds: &automotivev1.OSBuildsConfig{SharedBuildCache: &automotivev1.SharedBuildCacheConfig{Enabled: true, TTL: ttl}}}}
}

func testReconciler(t *testing.T, objects ...client.Object) (*Reconciler, client.Client, *[]string) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := automotivev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := imagev1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	var deleted []string
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.DeleteOption) error {
			if _, ok := obj.(*imagev1.ImageStreamTag); !ok {
				t.Fatalf("unexpected deletion of %T", obj)
			}
			deleted = append(deleted, obj.GetName())
			return nil
		},
	}).Build()
	return &Reconciler{Client: c, APIReader: c, Now: func() time.Time { return testNow }}, c, &deleted
}

func reconcileConfig(t *testing.T, r *Reconciler) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: "config"}}); err != nil {
		t.Fatal(err)
	}
}

// A tag no build has used for the TTL is removed. A build offered the tag
// uses it when it finishes, or now while it runs; a tag the controller has not
// seen before gets a whole TTL from now.
func TestExpiry(t *testing.T) {
	old, recent := "autosd-amd64-traditional-11111111", "autosd-amd64-traditional-22222222"
	seen := map[string]time.Time{old: daysAgo(40), recent: daysAgo(2)}
	for _, tc := range []struct {
		name     string
		ttl      string
		lastUsed map[string]time.Time
		builds   []client.Object
		want     []string
	}{
		{name: "unused past the TTL", lastUsed: seen, want: []string{old}},
		{name: "a finished build used it", lastUsed: seen,
			builds: []client.Object{seededBuild("done", old, automotivev1.ImageBuildPhaseCompleted, daysAgo(3))}},
		{name: "a failed build used it", lastUsed: seen,
			builds: []client.Object{seededBuild("failed", old, automotivev1.ImageBuildPhaseFailed, daysAgo(3))}},
		{name: "a build used it before the TTL", lastUsed: seen,
			builds: []client.Object{seededBuild("done", old, automotivev1.ImageBuildPhaseCompleted, daysAgo(35))}, want: []string{old}},
		{name: "a running build uses it", lastUsed: seen,
			builds: []client.Object{seededBuild("running", old, automotivev1.ImageBuildPhaseBuilding, time.Time{})}},
		{name: "expiry off", ttl: "0", lastUsed: seen},
		{name: "longer TTL", ttl: "1440h", lastUsed: seen},
		{name: "first seen", lastUsed: map[string]time.Time{recent: daysAgo(2)}},
		{name: "never recorded", lastUsed: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := seedStream(map[string]time.Time{old: daysAgo(40), recent: daysAgo(2)}, tc.lastUsed)
			r, _, deleted := testReconciler(t, append([]client.Object{stream, testConfig(tc.ttl)}, tc.builds...)...)
			reconcileConfig(t, r)
			var want []string
			for _, tag := range tc.want {
				want = append(want, tasks.SeedStreamName+":"+tag)
			}
			if !slices.Equal(*deleted, want) {
				t.Fatalf("deleted %v, want %v", *deleted, want)
			}
		})
	}
}

// Builds expire and are deleted, so the stream keeps when each tag was last
// used: the newest of its last push, the builds offered it and what it had
// recorded. Tags no longer in the stream are dropped.
func TestRecordsLastUse(t *testing.T) {
	stream := seedStream(
		map[string]time.Time{"used": daysAgo(20), "pushed": daysAgo(1), "unseen": daysAgo(50)},
		map[string]time.Time{"used": daysAgo(20), "pushed": daysAgo(9), "gone": daysAgo(5)})
	r, c, _ := testReconciler(t, stream, testConfig("0"),
		seededBuild("done", "used", automotivev1.ImageBuildPhaseCompleted, daysAgo(4)),
		seededBuild("other", "elsewhere", automotivev1.ImageBuildPhaseCompleted, daysAgo(1)))
	reconcileConfig(t, r)
	got := &imagev1.ImageStream{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(stream), got); err != nil {
		t.Fatal(err)
	}
	var lastUsed map[string]time.Time
	if err := json.Unmarshal([]byte(got.Annotations[seed.LastUsedAnnotation]), &lastUsed); err != nil {
		t.Fatalf("last-use annotation: %v", err)
	}
	want := map[string]time.Time{"used": daysAgo(4), "pushed": daysAgo(1), "unseen": testNow}
	if !maps.EqualFunc(lastUsed, want, time.Time.Equal) {
		t.Fatalf("last use = %v, want %v", lastUsed, want)
	}
}

// A running build keeps its tag from expiring without writing to the stream:
// only finished builds record a use, so reconciling while builds run leaves
// the stream alone.
func TestRunningBuildRecordsNoUse(t *testing.T) {
	old := "autosd-amd64-traditional-11111111"
	stream := seedStream(map[string]time.Time{old: daysAgo(40)}, map[string]time.Time{old: daysAgo(40)})
	r, c, deleted := testReconciler(t, stream, testConfig(""), seededBuild("running", old, automotivev1.ImageBuildPhaseBuilding, time.Time{}))
	before := &imagev1.ImageStream{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(stream), before); err != nil {
		t.Fatal(err)
	}
	reconcileConfig(t, r)
	if len(*deleted) != 0 {
		t.Fatalf("deleted %v while a build uses it", *deleted)
	}
	after := &imagev1.ImageStream{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(stream), after); err != nil {
		t.Fatal(err)
	}
	if after.ResourceVersion != before.ResourceVersion {
		t.Fatalf("the stream was written while a build ran: last use %s, was %s", after.Annotations[seed.LastUsedAnnotation], before.Annotations[seed.LastUsedAnnotation])
	}
}

// Only a build that was given a tag's seed uses the tag, while it runs and as
// of when it finished. One whose tag had no seed to give, or that ran while the
// cache was off or unreachable and so records no seed, does not.
func TestOnlyBuildsGivenASeedUseItsTag(t *testing.T) {
	spec := automotivev1.ImageBuildSpec{Architecture: "amd64", AIB: &automotivev1.AIBSpec{Distro: "autosd", Target: "qemu", Image: "quay.io/example/aib:1"}}
	tag := seed.Tag(&spec)
	for result, kept := range map[automotivev1.SeedResult]bool{
		"":                           false,
		automotivev1.SeedUnavailable: false,
		automotivev1.SeedOffered:     true,
		automotivev1.SeedRejected:    true,
		automotivev1.SeedHit:         true,
		automotivev1.SeedMiss:        true,
	} {
		for _, phase := range []string{automotivev1.ImageBuildPhaseBuilding, automotivev1.ImageBuildPhaseCompleted,
			automotivev1.ImageBuildPhaseFailed, automotivev1.ImageBuildPhaseCancelled, automotivev1.ImageBuildPhaseExpired} {
			t.Run(fmt.Sprintf("%s/%s", cmp.Or(result, "none"), phase), func(t *testing.T) {
				build := seededBuild("build", tag, phase, daysAgo(3))
				build.Spec, build.Status.PipelineRunName, build.Status.Seed.Result = spec, "run", result
				if result == "" {
					build.Status.Seed = nil
				}
				last := map[string]time.Time{tag: daysAgo(40)}
				r, _, deleted := testReconciler(t, testConfig(""), seedStream(last, last), build)
				reconcileConfig(t, r)
				if got := len(*deleted) == 0; got != kept {
					t.Fatalf("deleted %v, want the tag kept: %t", *deleted, kept)
				}
			})
		}
	}
}

// A build is given its tag's seed before its status says so, so a build that has
// not finished keeps the tag its spec names. One no seed applies to keeps none.
func TestUnrecordedBuildKeepsItsTag(t *testing.T) {
	spec := automotivev1.ImageBuildSpec{Architecture: "amd64", AIB: &automotivev1.AIBSpec{Distro: "autosd", Target: "qemu", Image: "quay.io/example/aib:1"}}
	secure := spec
	secure.SecureBuild = true
	tag := seed.Tag(&spec)
	for _, tc := range []struct {
		name  string
		phase string
		spec  automotivev1.ImageBuildSpec
		kept  bool
	}{
		{name: "just created", spec: spec, kept: true},
		{name: "starting", phase: automotivev1.ImageBuildPhaseBuilding, spec: spec, kept: true},
		{name: "finished", phase: automotivev1.ImageBuildPhaseFailed, spec: spec},
		{name: "no seed applies", phase: automotivev1.ImageBuildPhaseBuilding, spec: secure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := seedStream(map[string]time.Time{tag: daysAgo(40)}, map[string]time.Time{tag: daysAgo(40)})
			build := &automotivev1.ImageBuild{ObjectMeta: metav1.ObjectMeta{Name: "new", Namespace: testNamespace}, Spec: tc.spec,
				Status: automotivev1.ImageBuildStatus{Phase: tc.phase}}
			r, _, deleted := testReconciler(t, stream, testConfig(""), build)
			reconcileConfig(t, r)
			if kept := len(*deleted) == 0; kept != tc.kept {
				t.Fatalf("deleted %v, want the tag kept: %t", *deleted, tc.kept)
			}
		})
	}
}

// The cache may lag behind the builds, so expiry reads them from the API: a
// tag goes only if no build there uses it.
func TestExpiryReadsBuildsUncached(t *testing.T) {
	old := "autosd-amd64-traditional-11111111"
	objects := func() []client.Object {
		return []client.Object{testConfig(""), seedStream(map[string]time.Time{old: daysAgo(40)}, map[string]time.Time{old: daysAgo(40)})}
	}
	r, _, deleted := testReconciler(t, objects()...)
	live, _, _ := testReconciler(t, append(objects(), seededBuild("running", old, automotivev1.ImageBuildPhaseBuilding, time.Time{}))...)
	r.APIReader = live.APIReader
	reconcileConfig(t, r)
	if len(*deleted) != 0 {
		t.Fatalf("deleted %v while a build the cache lacks uses it", *deleted)
	}
}

// A build created once expiry has listed the builds is not on the list, but it
// is given no tag that has expired. So expiry goes by the time before the list:
// a tag that expires later may have been given to such a build.
func TestExpiryGoesByTheTimeBeforeTheList(t *testing.T) {
	tag := "autosd-amd64-traditional-11111111"
	last := map[string]time.Time{tag: daysAgo(30)}
	r, c, deleted := testReconciler(t, testConfig("720h"), seedStream(last, last))
	now := testNow
	r.Now = func() time.Time { return now }
	r.APIReader = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			now = now.Add(time.Minute)
			return c.List(ctx, list, opts...)
		},
	})
	reconcileConfig(t, r)
	if len(*deleted) != 0 {
		t.Fatalf("deleted %v, which had not expired when the builds were listed", *deleted)
	}
}

// Without the stream, or without the ImageStream API, there is nothing to expire.
func TestNoStream(t *testing.T) {
	r, _, deleted := testReconciler(t, testConfig(""))
	reconcileConfig(t, r)
	if len(*deleted) != 0 {
		t.Fatalf("deleted %v", *deleted)
	}
}
