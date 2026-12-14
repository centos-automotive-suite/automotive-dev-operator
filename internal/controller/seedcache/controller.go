// Package seedcache removes the tags of the shared build cache that no build
// has used for OperatorConfig's spec.osBuilds.sharedBuildCache.ttl.
package seedcache

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	automotivev1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	imagev1 "github.com/openshift/api/image/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// lastUsedAnnotation on the aib-seed ImageStream holds, as JSON, when each tag
// was last used. Builds expire and are deleted, so they cannot say it later.
const lastUsedAnnotation = "automotive.sdv.cloud.redhat.com/seed-last-used"

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=imagebuilds,verbs=get;list;watch
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=get;patch
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreamtags,verbs=delete

// Reconciler reads uncached, so it needs no watch on ImageStreams, and runs
// hourly as well as when a build's use of the cache changes.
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
	builds := &automotivev1.ImageBuildList{}
	if err := r.APIReader.List(ctx, builds, client.InNamespace(req.Namespace)); err != nil {
		return again, err
	}
	now := r.Now().UTC()
	before := stream.DeepCopy()
	lastUsed, err := recordUses(stream, builds.Items, now)
	if err != nil {
		return again, err
	}
	if !reflect.DeepEqual(before.Annotations, stream.Annotations) {
		if err := r.Patch(ctx, stream, client.MergeFrom(before)); err != nil {
			return again, err
		}
	}
	if ttl == 0 {
		return again, nil
	}
	for tag, last := range lastUsed {
		if now.Sub(last) <= ttl {
			continue
		}
		// Removing an ImageStreamTag removes its history; the registry's
		// pruning reclaims the images.
		ist := &imagev1.ImageStreamTag{ObjectMeta: metav1.ObjectMeta{Namespace: req.Namespace, Name: tasks.SeedStreamName + ":" + tag}}
		if err := r.Delete(ctx, ist); err != nil && !apierrors.IsNotFound(err) {
			return again, err
		}
		log.FromContext(ctx).Info("Removed unused shared build cache tag", "tag", tag, "lastUsed", last)
	}
	return again, nil
}

// recordUses returns when each tag of stream was last used, and records it in
// stream's annotation: the newest of its last push, the builds offered it, and
// what the annotation held. A build uses a tag until it finishes. A tag first
// seen counts as used now, so expiry never removes it before a whole TTL.
func recordUses(stream *imagev1.ImageStream, builds []automotivev1.ImageBuild, now time.Time) (map[string]time.Time, error) {
	used := map[string]time.Time{}
	for i := range builds {
		status := &builds[i].Status
		if status.Seed == nil {
			continue
		}
		at := now
		if automotivev1.IsTerminalBuildPhase(status.Phase) {
			// A build gets its completion time when it reaches a terminal phase.
			if status.CompletionTime == nil {
				continue
			}
			at = status.CompletionTime.Time
		}
		if at.After(used[status.Seed.Tag]) {
			used[status.Seed.Tag] = at
		}
	}
	recorded := map[string]time.Time{}
	if value := stream.Annotations[lastUsedAnnotation]; value != "" {
		if err := json.Unmarshal([]byte(value), &recorded); err != nil {
			return nil, fmt.Errorf("invalid %s annotation: %w", lastUsedAnnotation, err)
		}
	}
	lastUsed := map[string]time.Time{}
	for _, history := range stream.Status.Tags {
		last, seen := recorded[history.Tag]
		if !seen {
			last = now
		}
		for _, item := range history.Items {
			if item.Created.After(last) {
				last = item.Created.Time
			}
		}
		if used[history.Tag].After(last) {
			last = used[history.Tag]
		}
		lastUsed[history.Tag] = last.UTC()
	}
	value, err := json.Marshal(lastUsed)
	if err != nil {
		return nil, err
	}
	if stream.Annotations == nil {
		stream.Annotations = map[string]string{}
	}
	stream.Annotations[lastUsedAnnotation] = string(value)
	return lastUsed, nil
}
