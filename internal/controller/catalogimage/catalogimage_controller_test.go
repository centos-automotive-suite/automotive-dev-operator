/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package catalogimage

import (
	"context"
	"testing"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

func newReconcilerWith(objs ...client.Object) *CatalogImageReconciler {
	scheme := newPublisherTestScheme()
	return &CatalogImageReconciler{
		Client: fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(objs...).
			WithStatusSubresource(&automotivev1alpha1.CatalogImage{}).
			Build(),
		Scheme:         scheme,
		Log:            logr.Discard(),
		RegistryClient: &stubRegistryClient{},
	}
}

func testCatalogImage(finalizers ...string) *automotivev1alpha1.CatalogImage {
	return &automotivev1alpha1.CatalogImage{
		ObjectMeta: metav1.ObjectMeta{Name: "img", Namespace: "test-ns", Finalizers: finalizers},
		Spec:       automotivev1alpha1.CatalogImageSpec{RegistryURL: "quay.io/test/img:latest"},
	}
}

func reconcileCatalogImage(t *testing.T, r *CatalogImageReconciler, ci *automotivev1alpha1.CatalogImage) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ci)}); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
}

// The CatalogImage finalizer cleaned nothing up, yet it left the namespace of
// an operator install stuck in Terminating: deleting a namespace removes the
// build controller's pod before the CatalogImages, so nothing removed it.
func TestReconcileDoesNotAddFinalizer(t *testing.T) {
	ci := testCatalogImage()
	r := newReconcilerWith(ci)

	reconcileCatalogImage(t, r, ci)

	got := &automotivev1alpha1.CatalogImage{}
	if err := r.Get(context.Background(), client.ObjectKeyFromObject(ci), got); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if len(got.Finalizers) != 0 {
		t.Fatalf("finalizers = %v, want none", got.Finalizers)
	}
	if got.Status.Phase != automotivev1alpha1.CatalogImagePhaseVerifying {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, automotivev1alpha1.CatalogImagePhaseVerifying)
	}
}

func TestReconcileRemovesLegacyFinalizer(t *testing.T) {
	ci := testCatalogImage(automotivev1alpha1.CatalogImageFinalizer)
	r := newReconcilerWith(ci)

	reconcileCatalogImage(t, r, ci)

	got := &automotivev1alpha1.CatalogImage{}
	if err := r.Get(context.Background(), client.ObjectKeyFromObject(ci), got); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if controllerutil.ContainsFinalizer(got, automotivev1alpha1.CatalogImageFinalizer) {
		t.Fatalf("finalizers = %v, want the legacy finalizer removed", got.Finalizers)
	}
	if got.Status.Phase != automotivev1alpha1.CatalogImagePhaseVerifying {
		t.Fatalf("phase = %q, want reconciliation to carry on to %q", got.Status.Phase, automotivev1alpha1.CatalogImagePhaseVerifying)
	}
}

func TestReconcileReleasesDeletedCatalogImageWithLegacyFinalizer(t *testing.T) {
	ci := testCatalogImage(automotivev1alpha1.CatalogImageFinalizer, "example.com/keep")
	r := newReconcilerWith(ci)
	ctx := context.Background()
	if err := r.Delete(ctx, ci); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	reconcileCatalogImage(t, r, ci)

	got := &automotivev1alpha1.CatalogImage{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(ci), got); err != nil {
		if apierrors.IsNotFound(err) {
			t.Fatal("CatalogImage is gone, but another controller's finalizer should have kept it")
		}
		t.Fatalf("Get() error = %v", err)
	}
	if want := []string{"example.com/keep"}; len(got.Finalizers) != 1 || got.Finalizers[0] != want[0] {
		t.Fatalf("finalizers = %v, want %v", got.Finalizers, want)
	}
}
