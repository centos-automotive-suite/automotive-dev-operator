package seedcache

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	automotivev1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	imagev1 "github.com/openshift/api/image/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const testNamespace = "builds"

var testNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// expire runs expiry once on a namespace with objects and an OperatorConfig
// with ttl, and returns the ImageStreamTags it deletes.
func expire(t *testing.T, ttl string, funcs interceptor.Funcs, objects ...client.Object) []string {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := automotivev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := imagev1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	config := &automotivev1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: testNamespace},
		Spec: automotivev1.OperatorConfigSpec{OSBuilds: &automotivev1.OSBuildsConfig{SharedBuildCache: &automotivev1.SharedBuildCacheConfig{Enabled: true, TTL: ttl}}}}
	var deleted []string
	funcs.Delete = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		if _, ok := obj.(*imagev1.ImageStreamTag); !ok {
			t.Fatalf("unexpected deletion of %T", obj)
		}
		deleted = append(deleted, obj.GetName())
		// The fake client has no ImageStreamTags, as when one is gone already.
		return c.Delete(ctx, obj, opts...)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objects, config)...).WithInterceptorFuncs(funcs).Build()
	r := &Reconciler{Client: c, APIReader: c, Now: func() time.Time { return testNow }}
	result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(config)})
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != time.Hour {
		t.Errorf("expiry runs again after %s, want hourly", result.RequeueAfter)
	}
	return deleted
}

// A tag expires a TTL after the last build published to it, and is removed a
// day later: until it expired a build may have been given its seed, which that
// build's pod then has to pull.
func TestExpiry(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name string
		ttl  string
		// ages are how long ago builds published to the tag, newest first.
		ages    []time.Duration
		removed bool
	}{
		{name: "published within the TTL", ages: []time.Duration{29 * day}},
		{name: "expired within the last day", ages: []time.Duration{31*day - time.Hour}},
		{name: "expired more than a day ago", ages: []time.Duration{31*day + time.Hour}, removed: true},
		{name: "published to again since", ages: []time.Duration{29 * day, 60 * day}},
		{name: "never published to"},
		{name: "shorter TTL", ttl: "24h", ages: []time.Duration{2*day + time.Hour}, removed: true},
		{name: "longer TTL", ttl: "1440h", ages: []time.Duration{60 * day}},
		{name: "expiry off", ttl: "0", ages: []time.Duration{400 * day}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history := imagev1.NamedTagEventList{Tag: "autosd-amd64-traditional-11111111"}
			for _, age := range tc.ages {
				history.Items = append(history.Items, imagev1.TagEvent{Image: "sha256:" + strings.Repeat("a", 64), Created: metav1.NewTime(testNow.Add(-age))})
			}
			stream := seed.NewStream(testNamespace)
			stream.Status.Tags = []imagev1.NamedTagEventList{history,
				{Tag: "autosd-amd64-bootc-22222222", Items: []imagev1.TagEvent{{Created: metav1.NewTime(testNow)}}}}
			var want []string
			if tc.removed {
				want = []string{tasks.SeedStreamName + ":" + history.Tag}
			}
			if deleted := expire(t, tc.ttl, interceptor.Funcs{}, stream); !slices.Equal(deleted, want) {
				t.Fatalf("deleted %v, want %v", deleted, want)
			}
		})
	}
}

// Without the stream, or without the ImageStream API, there is nothing to expire.
func TestNothingToExpire(t *testing.T) {
	noAPI := interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*imagev1.ImageStream); ok {
			return &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "image.openshift.io", Kind: "ImageStream"}}
		}
		return c.Get(ctx, key, obj, opts...)
	}}
	for name, funcs := range map[string]interceptor.Funcs{"no stream": {}, "no ImageStream API": noAPI} {
		t.Run(name, func(t *testing.T) {
			if deleted := expire(t, "", funcs); len(deleted) != 0 {
				t.Fatalf("deleted %v", deleted)
			}
		})
	}
}
