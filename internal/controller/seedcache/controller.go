// Package seedcache removes the tags of the shared build cache that no build
// has used for OperatorConfig's spec.osBuilds.sharedBuildCache.ttl.
package seedcache

import (
	"context"
	"reflect"
	"time"

	automotivev1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/cacheretention"
	imagev1 "github.com/openshift/api/image/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagebuilds,verbs=get;list;watch
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=get;update
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreamtags,verbs=delete

// Reconciler reads the stream uncached, so it needs no watch on ImageStreams,
// and the builds too: a cache that lags could hide the build that was just
// given a tag. It runs hourly as well as when a build's use of the cache
// changes.
type Reconciler struct {
	client.Client
	APIReader client.Reader
	Now       func() time.Time
}

func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueue := handler.EnqueueRequestsFromMapFunc(func(_ context.Context, obj client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: obj.GetNamespace(), Name: "config"}}}
	})
	return ctrl.NewControllerManagedBy(mgr).Named("seed-cache").
		WithEventFilter(useEvents()).
		For(&automotivev1.OperatorConfig{}).
		Watches(&automotivev1.ImageBuild{}, enqueue).Complete(r)
}

// useEvents passes the changes that move a tag's last use or the TTL.
func useEvents() predicate.Predicate {
	return predicate.Funcs{
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			switch next := e.ObjectNew.(type) {
			case *automotivev1.OperatorConfig:
				return e.ObjectOld.GetGeneration() != next.Generation
			case *automotivev1.ImageBuild:
				previous := e.ObjectOld.(*automotivev1.ImageBuild)
				return !reflect.DeepEqual(previous.Status.Seed, next.Status.Seed) ||
					!previous.Status.CompletionTime.Equal(next.Status.CompletionTime)
			default:
				return false
			}
		},
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Name != "config" {
		return ctrl.Result{}, nil
	}
	again := ctrl.Result{RequeueAfter: time.Hour}
	config := &automotivev1.OperatorConfig{}
	if err := r.APIReader.Get(ctx, req.NamespacedName, config); err != nil {
		return again, client.IgnoreNotFound(err)
	}
	ttl, err := config.Spec.OSBuilds.GetSharedBuildCacheTTL()
	if err != nil {
		return again, err
	}
	stream := &imagev1.ImageStream{}
	if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: tasks.SeedStreamName}, stream); err != nil {
		if apierrors.IsNotFound(err) || apimeta.IsNoMatchError(err) {
			return again, nil
		}
		return again, err
	}
	// A build created after the list is given no tag that has expired by now.
	now := r.Now().UTC()
	builds := &automotivev1.ImageBuildList{}
	if err := r.APIReader.List(ctx, builds, client.InNamespace(req.Namespace)); err != nil {
		return again, err
	}
	finished, running := uses(builds.Items)
	lastUsed, changed, err := cacheretention.LastUsed(stream, seed.LastUsedAnnotation, stream.Status.Tags,
		func(string) time.Time { return now },
		func(history imagev1.NamedTagEventList) time.Time { return finished[history.Tag] })
	if err != nil {
		return again, err
	}
	if changed {
		if err := r.Update(ctx, stream); err != nil {
			return again, err
		}
	}
	for tag, last := range lastUsed {
		if running[tag] || !seed.Expired(last, now, ttl) {
			continue
		}
		if err := cacheretention.Remove(ctx, r.Client, stream, tag); err != nil {
			return again, err
		}
		log.FromContext(ctx).Info("Removed unused shared build cache tag", "tag", tag, "lastUsed", last)
	}
	return again, nil
}

// uses returns when finished builds last used each tag, and the tags that
// running builds use, which expiry keeps. A build gets its completion time
// when it reaches a terminal phase. Only a build that was given a tag's seed
// uses the tag; what a build publishes counts as a push. A build is given a
// seed before its status records that along with its run, so until then its
// spec names the tag.
func uses(builds []automotivev1.ImageBuild) (map[string]time.Time, map[string]bool) {
	finished, running := map[string]time.Time{}, map[string]bool{}
	for i := range builds {
		spec, status := &builds[i].Spec, &builds[i].Status
		terminal := automotivev1.IsTerminalBuildPhase(status.Phase)
		given := status.Seed != nil && status.Seed.Result != automotivev1.SeedUnavailable
		switch {
		case given && !terminal:
			running[status.Seed.Tag] = true
		case given && status.CompletionTime != nil && status.CompletionTime.After(finished[status.Seed.Tag]):
			finished[status.Seed.Tag] = status.CompletionTime.Time
		case !terminal && status.PipelineRunName == "" && seed.Applies(spec):
			running[seed.Tag(spec)] = true
		}
	}
	return finished, running
}
