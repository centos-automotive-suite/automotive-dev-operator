// Package seedcache removes the tags of the shared build cache that no build has
// published to for OperatorConfig's spec.osBuilds.sharedBuildCache.ttl.
package seedcache

import (
	"context"
	"time"

	automotivev1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	imagev1 "github.com/openshift/api/image/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=get
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreamtags,verbs=delete

// removalDelay is how long an expired tag stays. No build is given its seed any
// more, but one that was given it just before still has to pull it, and the
// registry serves an image only while a tag's history lists it.
const removalDelay = 24 * time.Hour

// Reconciler runs hourly. It reads the stream uncached, so it needs no watch on
// ImageStreams.
type Reconciler struct {
	client.Client
	APIReader client.Reader
	Now       func() time.Time
}

func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).Named("seed-cache").
		For(&automotivev1.OperatorConfig{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).Complete(r)
}

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Name != "config" {
		return ctrl.Result{}, nil
	}
	config := &automotivev1.OperatorConfig{}
	if err := r.Get(ctx, req.NamespacedName, config); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	ttl, err := config.Spec.OSBuilds.GetSharedBuildCacheTTL()
	if err != nil {
		return ctrl.Result{}, err
	}
	// Without the stream or the ImageStream API there are no tags to expire yet.
	stream := seed.NewStream(req.Namespace)
	err = r.APIReader.Get(ctx, client.ObjectKeyFromObject(stream), stream)
	if err != nil && !apierrors.IsNotFound(err) && !apimeta.IsNoMatchError(err) {
		return ctrl.Result{}, err
	}
	for _, tag := range stream.Status.Tags {
		if len(tag.Items) == 0 || !seed.Expired(tag.Items[0].Created.Time, r.Now().Add(-removalDelay), ttl) {
			continue
		}
		// Removing an ImageStreamTag removes its history, not just its spec
		// entry; the registry's pruning reclaims the images.
		ist := &imagev1.ImageStreamTag{ObjectMeta: metav1.ObjectMeta{Namespace: stream.Namespace, Name: stream.Name + ":" + tag.Tag}}
		if err := r.Delete(ctx, ist); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		log.FromContext(ctx).Info("Removed expired shared build cache tag", "tag", tag.Tag, "published", tag.Items[0].Created)
	}
	return ctrl.Result{RequeueAfter: time.Hour}, nil
}
