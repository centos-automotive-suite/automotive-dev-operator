// Package operatorconfig provides the controller for managing OperatorConfig custom resources.
package operatorconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	imagev1 "github.com/openshift/api/image/v1"
	routev1 "github.com/openshift/api/route/v1"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
)

const (
	// finalizerName is no longer added, only removed.
	finalizerName           = "operatorconfig.automotive.sdv.cloud.redhat.com/finalizer"
	buildAPIName            = "ado-build-api"
	phaseFailed             = "Failed"
	internalJWTSecretName   = "ado-build-api-internal-jwt"
	unmanagedAnnotationKey  = "automotive.sdv.cloud.redhat.com/unmanaged"
	unmanagedAnnotationTrue = "true"
)

// targetDefaultsYAML is the default content for the aib-target-defaults ConfigMap.
// It defines per-target build defaults (architecture, extra args, partition rules).
var targetDefaultsYAML = `targets:
  ride4_sa8775p_sx_r3:
    architecture: arm64
    extraArgs: ["--separate-partitions"]
    include: ["system_a", "system_b", "boot_a", "boot_b", "abl_a", "abl_b"]
    defaultFormat: "simg"
    acceptedFormats: ["simg"]
    acceptedArchitectures: ["arm64"]
  ride4_sa8775p_sx:
    architecture: arm64
    extraArgs: ["--separate-partitions"]
    include: ["system_a", "system_b", "boot_a", "boot_b", "abl_a", "abl_b"]
    defaultFormat: "simg"
    acceptedFormats: ["simg"]
    acceptedArchitectures: ["arm64"]
  ride4_sa8650p_sx_r3:
    architecture: arm64
    extraArgs: ["--separate-partitions"]
    include: ["system_a", "system_b", "boot_a", "boot_b", "abl_a", "abl_b"]
    defaultFormat: "simg"
    acceptedFormats: ["simg"]
    acceptedArchitectures: ["arm64"]
  ebbr:
    architecture: arm64
    defaultFormat: "simg"
    acceptedFormats: ["simg", "raw"]
    acceptedArchitectures: ["arm64"]
  j784s4evm:
    architecture: arm64
    defaultFormat: "simg"
    acceptedFormats: ["simg", "raw"]
    acceptedArchitectures: ["arm64"]
  qemu:
    defaultFormat: "raw"
    acceptedFormats: ["qcow2", "raw"]
    acceptedArchitectures: ["amd64", "arm64", "x86_64", "aarch64"]
`

// isNoMatchError checks if error is "no matches for kind" error (CRD doesn't exist)
func isNoMatchError(err error) bool {
	if err == nil {
		return false
	}
	if apimeta.IsNoMatchError(err) {
		return true
	}
	errMsg := strings.ToLower(err.Error())
	return strings.Contains(errMsg, "no matches for kind \"route\"") ||
		strings.Contains(errMsg, "no matches for kind \"ingress\"")
}

// detectOpenShift checks if we're running on OpenShift by looking for OpenShift-specific APIs.
// The probe uses the reconciled namespace so it works with namespace-scoped caches.
func (r *OperatorConfigReconciler) detectOpenShift(ctx context.Context, namespace string) bool {
	if r.IsOpenShift != nil {
		return *r.IsOpenShift
	}
	if namespace == "" {
		namespace = "default"
	}

	route := &routev1.Route{}
	route.Name = "test"
	route.Namespace = namespace
	err := r.Get(ctx, client.ObjectKey{Name: "test", Namespace: namespace}, route)

	// Route API exists on OpenShift; probing a dummy object should return NotFound there.
	// Any ambiguous error is treated as non-OpenShift to avoid creating OpenShift-only resources on Kubernetes.
	isOpenShift := err == nil || errors.IsNotFound(err)
	if err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
		r.Log.Error(err, "OpenShift detection probe failed unexpectedly, defaulting to non-OpenShift")
		isOpenShift = false
	}

	r.IsOpenShift = &isOpenShift
	r.Log.Info("Platform detected", "isOpenShift", isOpenShift)
	return isOpenShift
}

// detectJumpstarter checks if Jumpstarter CRDs are installed in the cluster
func (r *OperatorConfigReconciler) detectJumpstarter(ctx context.Context) bool {
	if r.IsJumpstarter != nil {
		return *r.IsJumpstarter
	}

	// Try to get the Exporter CRD
	crd := &apiextensionsv1.CustomResourceDefinition{}
	err := r.Get(ctx, client.ObjectKey{Name: "exporters.jumpstarter.dev"}, crd)

	if err == nil {
		// Successfully found Jumpstarter CRD - cache positive result
		detected := true
		r.IsJumpstarter = &detected
		r.Log.Info("Jumpstarter detection", "available", true)
		return true
	}

	if errors.IsNotFound(err) {
		// Definitively not found - cache negative result
		detected := false
		r.IsJumpstarter = &detected
		r.Log.Info("Jumpstarter detection", "available", false)
		return false
	}

	// Transient error (RBAC, network, etc.) - don't cache, allow retry
	r.Log.Error(err, "Failed to check for Jumpstarter CRDs, will retry on next reconciliation")
	return false
}

// OperatorConfigReconciler reconciles an OperatorConfig object
//
//nolint:revive // Name follows Kubebuilder convention for reconcilers
type OperatorConfigReconciler struct {
	client.Client
	Scheme        *runtime.Scheme
	Log           logr.Logger
	IsOpenShift   *bool
	IsJumpstarter *bool
}

// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=automotive.sdv.cloud.redhat.com,namespace=system,resources=operatorconfigs/finalizers,verbs=update
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,namespace=system,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",namespace=system,resources=serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,namespace=system,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles;clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=route.openshift.io,namespace=system,resources=routes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,namespace=system,resources=ingresses,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=tekton.dev,namespace=system,resources=tasks;pipelines;pipelineruns,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=security.openshift.io,resources=securitycontextconstraints,verbs=get;list;watch;create;update;patch;delete;use
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=image.openshift.io,namespace=system,resources=imagestreams,verbs=create
// +kubebuilder:rbac:groups=monitoring.coreos.com,namespace=system,resources=servicemonitors,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,resourceNames=ado-metrics-reader,verbs=bind

// setCondition sets a condition on the OperatorConfig status
func (r *OperatorConfigReconciler) setCondition(
	config *automotivev1alpha1.OperatorConfig,
	conditionType string,
	status metav1.ConditionStatus,
	reason, message string,
) {
	apimeta.SetStatusCondition(&config.Status.Conditions, metav1.Condition{
		Type:               conditionType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: config.Generation,
	})
}

// Reconcile reconciles the OperatorConfig resource lifecycle.
func (r *OperatorConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.Log.WithValues("operatorconfig", req.NamespacedName)
	log.Info("=== Reconciliation started ===")

	config := &automotivev1alpha1.OperatorConfig{}
	if err := r.Get(ctx, req.NamespacedName, config); err != nil {
		if errors.IsNotFound(err) {
			// No finalizer holds the OperatorConfig, so clean up once it is gone.
			return ctrl.Result{}, r.cleanup(ctx, req.Namespace)
		}
		log.Error(err, "Failed to get OperatorConfig")
		return ctrl.Result{}, err
	}

	// Remove the finalizer earlier versions added. Namespace deletion removes
	// the operator's pod first, so nothing removed it and the namespace stayed
	// Terminating.
	if controllerutil.RemoveFinalizer(config, finalizerName) {
		if err := r.Update(ctx, config); err != nil {
			log.Error(err, "Failed to remove finalizer")
			return ctrl.Result{}, err
		}
		// GenerationChangedPredicate drops this Update; continue here.
	}
	if !config.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil // cleanup runs once the object is gone
	}

	r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReconciling, metav1.ConditionTrue, "Reconciling", "Reconciliation in progress")

	if err := r.deployWorkloadAccountsPolicy(ctx, config); err != nil {
		log.Error(err, "Failed to deploy workload accounts policy")
		return ctrl.Result{}, err
	}

	// Reconcile OSBuilds
	log.Info("Processing OSBuilds configuration", "osBuilds", config.Spec.OSBuilds, "generation", config.Generation)
	if config.Spec.OSBuilds != nil && config.Spec.OSBuilds.Enabled {
		if err := r.deployOSBuilds(ctx, config); err != nil {
			log.Error(err, "Failed to deploy OSBuilds")
			failMsg := fmt.Sprintf("Failed to deploy OSBuilds: %v", err)
			config.Status.Phase = phaseFailed
			config.Status.Message = failMsg
			config.Status.OSBuildsDeployed = false
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReady, metav1.ConditionFalse, "DeployFailed", failMsg)
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionDegraded, metav1.ConditionTrue, "DeployFailed", failMsg)
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReconciling, metav1.ConditionFalse, "ReconcileFailed", failMsg)
			if updateErr := r.Status().Update(ctx, config); updateErr != nil {
				log.Error(updateErr, "Failed to update status on deploy error")
			}
			return ctrl.Result{}, err
		}
		config.Status.OSBuildsDeployed = true
		config.Status.Phase = "Ready"
		config.Status.Message = "OSBuilds deployed successfully"
	} else {
		if err := r.cleanupOSBuilds(ctx, config); err != nil {
			log.Error(err, "Failed to cleanup OSBuilds")
			failMsg := fmt.Sprintf("Failed to cleanup OSBuilds: %v", err)
			config.Status.Phase = phaseFailed
			config.Status.Message = failMsg
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReady, metav1.ConditionFalse, "CleanupFailed", failMsg)
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionDegraded, metav1.ConditionTrue, "CleanupFailed", failMsg)
			r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReconciling, metav1.ConditionFalse, "ReconcileFailed", failMsg)
			if updateErr := r.Status().Update(ctx, config); updateErr != nil {
				log.Error(updateErr, "Failed to update status on cleanup error")
			}
			return ctrl.Result{}, err
		}
		config.Status.OSBuildsDeployed = false
		config.Status.Phase = "Ready"
		config.Status.Message = "OSBuilds disabled"
	}

	// Detect Jumpstarter availability: explicitly configured or auto-detected from local CRDs
	config.Status.JumpstarterAvailable = config.Spec.Jumpstarter != nil || r.detectJumpstarter(ctx)

	// Reconciliation succeeded -- set final conditions
	r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReady, metav1.ConditionTrue, "ReconcileSucceeded", "OperatorConfig reconciled successfully")
	r.setCondition(config, automotivev1alpha1.OperatorConfigConditionDegraded, metav1.ConditionFalse, "ReconcileSucceeded", "OperatorConfig reconciled successfully")
	r.setCondition(config, automotivev1alpha1.OperatorConfigConditionReconciling, metav1.ConditionFalse, "ReconcileSucceeded", "Reconciliation complete")

	// Reconcile monitoring and tracing status
	if _, err := r.reconcileMonitoring(ctx, config); err != nil {
		return ctrl.Result{}, err
	}

	tracingEnabled := config.Spec.Tracing != nil && config.Spec.Tracing.Enabled
	config.Status.TracingEnabled = tracingEnabled

	log.Info("Updating status",
		"phase", config.Status.Phase,
		"osBuildsDeployed", config.Status.OSBuildsDeployed,
		"jumpstarterAvailable", config.Status.JumpstarterAvailable,
		"monitoringEnabled", config.Status.MonitoringEnabled,
		"tracingEnabled", config.Status.TracingEnabled)
	if err := r.Status().Update(ctx, config); err != nil {
		log.Error(err, "Failed to update status")
		return ctrl.Result{}, err
	}

	log.Info("=== Reconciliation completed successfully ===")
	return ctrl.Result{}, nil
}

// cleanup deletes what the OperatorConfig in namespace deployed, once no
// OperatorConfig is left there. Every OperatorConfig in a namespace deploys the
// same objects, so while one remains, they are still in use.
//
// It is idempotent and may run several times after one deletion: deleting the
// owned objects re-queues the owner.
func (r *OperatorConfigReconciler) cleanup(ctx context.Context, namespace string) error {
	remaining := &automotivev1alpha1.OperatorConfigList{}
	if err := r.List(ctx, remaining, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("failed to list OperatorConfigs: %w", err)
	}
	if len(remaining.Items) > 0 {
		return nil
	}
	r.Log.Info("No OperatorConfig left, cleaning up", "namespace", namespace)

	// The cleanup functions only read the namespace.
	config := &automotivev1alpha1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Namespace: namespace}}
	if err := r.cleanupOSBuilds(ctx, config); err != nil {
		return fmt.Errorf("failed to cleanup OSBuilds: %w", err)
	}
	if err := r.cleanupServiceMonitor(ctx, config); err != nil {
		return fmt.Errorf("failed to cleanup ServiceMonitor: %w", err)
	}
	if err := r.cleanupWorkloadAccountsPolicy(ctx, config); err != nil {
		return fmt.Errorf("failed to cleanup workload accounts policy: %w", err)
	}
	return nil
}

func (r *OperatorConfigReconciler) deployBuildAPI(ctx context.Context, owner *automotivev1alpha1.OperatorConfig) error {
	r.Log.Info("Starting Build-API deployment")

	// Ensure internal JWT secret for build-api
	if err := r.ensureBuildAPIInternalJWTSecret(ctx, owner); err != nil {
		r.Log.Error(err, "Failed to ensure build-api internal JWT secret")
		return fmt.Errorf("failed to ensure build-api internal JWT secret: %w", err)
	}

	// Build API now reads authentication configuration directly from OperatorConfig CRD
	// No need to generate ConfigMap anymore
	r.Log.Info("Build API will read authentication config directly from OperatorConfig")

	// Create/update build-api deployment
	r.Log.Info("Creating/updating build-api deployment")
	buildAPIDeployment := r.buildBuildAPIDeployment(owner.Namespace, owner)
	if err := r.createOrUpdate(ctx, buildAPIDeployment, owner); err != nil {
		r.Log.Error(err, "Failed to create/update build-api deployment")
		return fmt.Errorf("failed to create/update build-api deployment: %w", err)
	}
	r.Log.Info("Build-API deployment created/updated successfully")

	// Create/update build-api service
	r.Log.Info("Creating/updating build-api service")
	buildAPIService := r.buildBuildAPIService(owner.Namespace)
	if err := r.createOrUpdate(ctx, buildAPIService, owner); err != nil {
		r.Log.Error(err, "Failed to create/update build-api service")
		return fmt.Errorf("failed to create/update build-api service: %w", err)
	}
	r.Log.Info("Build-API service created/updated successfully")

	// Create/update build-api route (OpenShift)
	r.Log.Info("Creating/updating build-api route")
	buildAPIRoute := r.buildBuildAPIRoute(owner.Namespace, owner)
	if err := r.createOrUpdate(ctx, buildAPIRoute, owner); err != nil {
		r.Log.Error(err, "Failed to create/update build-api route (this is expected on non-OpenShift clusters)")
	} else {
		r.Log.Info("Build-API route created/updated successfully")
	}

	// Create/update build-api ingress (Kubernetes)
	r.Log.Info("Creating/updating build-api ingress")
	buildAPIIngress := r.buildBuildAPIIngress(owner.Namespace)
	if err := r.createOrUpdate(ctx, buildAPIIngress, owner); err != nil {
		r.Log.Error(err,
			"Failed to create/update build-api ingress (expected if ingress controller is not installed)")
	} else {
		r.Log.Info("Build-API ingress created/updated successfully")
	}

	r.Log.Info("Build-API deployment completed successfully")
	return nil
}

func (r *OperatorConfigReconciler) cleanupBuildAPI(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	// Delete build-api deployment
	deployment := &appsv1.Deployment{}
	deployment.Name = buildAPIName
	deployment.Namespace = config.Namespace
	if err := r.Delete(ctx, deployment); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete build-api deployment: %w", err)
	}

	// Delete build-api service
	service := &corev1.Service{}
	service.Name = buildAPIName
	service.Namespace = config.Namespace
	if err := r.Delete(ctx, service); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete build-api service: %w", err)
	}

	// Delete build-api route (OpenShift only)
	route := &routev1.Route{}
	route.Name = buildAPIName
	route.Namespace = config.Namespace
	if err := r.Delete(ctx, route); err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
		r.Log.Error(err, "Failed to delete build-api route (ignoring, expected on non-OpenShift clusters)")
	}

	// Delete build-api ingress
	ingress := &networkingv1.Ingress{}
	ingress.Name = buildAPIName
	ingress.Namespace = config.Namespace
	if err := r.Delete(ctx, ingress); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete build-api ingress: %w", err)
	}

	// Delete build-api internal JWT secret
	jwtSecret := &corev1.Secret{}
	jwtSecret.Name = internalJWTSecretName
	jwtSecret.Namespace = config.Namespace
	if err := r.Delete(ctx, jwtSecret); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete build-api internal JWT secret: %w", err)
	}

	return nil
}

const internalJWTExpiryThreshold = 30 * 24 * time.Hour // Regenerate when within 30 days of expiry

func (r *OperatorConfigReconciler) ensureBuildAPIInternalJWTSecret(ctx context.Context, owner *automotivev1alpha1.OperatorConfig) error {
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Name: internalJWTSecretName, Namespace: owner.Namespace}, secret)
	if err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("failed to get internal JWT secret %s: %w", internalJWTSecretName, err)
		}
		// Secret doesn't exist, create it
		secret, err = r.buildInternalJWTSecret(internalJWTSecretName, owner.Namespace)
		if err != nil {
			return fmt.Errorf("failed to build internal JWT secret: %w", err)
		}
		if err := r.Create(ctx, secret); err != nil {
			return fmt.Errorf("failed to create internal JWT secret %s: %w", internalJWTSecretName, err)
		}
		r.Log.Info("Created internal JWT secret", "name", internalJWTSecretName)
		return nil
	}
	// Secret exists: check expiry and regenerate if expired or within threshold
	expiresAtBytes, ok := secret.Data["expires-at"]
	if !ok {
		// No expires-at (old secret format), regenerate
		r.Log.Info("Internal JWT secret missing expires-at, regenerating", "name", internalJWTSecretName)
		return r.regenerateInternalJWTSecret(ctx, owner)
	}
	expiresAt, err := time.Parse(time.RFC3339, string(expiresAtBytes))
	if err != nil {
		r.Log.Info("Internal JWT secret has invalid expires-at, regenerating", "name", internalJWTSecretName, "error", err)
		return r.regenerateInternalJWTSecret(ctx, owner)
	}
	if time.Until(expiresAt) < internalJWTExpiryThreshold {
		r.Log.Info("Internal JWT secret expired or expiring soon, regenerating", "name", internalJWTSecretName, "expiresAt", expiresAt)
		return r.regenerateInternalJWTSecret(ctx, owner)
	}
	return nil
}

func (r *OperatorConfigReconciler) regenerateInternalJWTSecret(ctx context.Context, owner *automotivev1alpha1.OperatorConfig) error {
	secret, err := r.buildInternalJWTSecret(internalJWTSecretName, owner.Namespace)
	if err != nil {
		return fmt.Errorf("failed to build internal JWT secret: %w", err)
	}
	existing := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: internalJWTSecretName, Namespace: owner.Namespace}, existing); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}
		return r.Create(ctx, secret)
	}
	secret.SetResourceVersion(existing.GetResourceVersion())
	if err := r.Update(ctx, secret); err != nil {
		return fmt.Errorf("failed to update internal JWT secret %s: %w", internalJWTSecretName, err)
	}
	r.Log.Info("Regenerated internal JWT secret", "name", internalJWTSecretName)
	return nil
}

// specHashAnnotation stores a hash of the desired object state to skip
// no-op updates that would otherwise trigger watch events and unnecessary
// re-reconciliation (reconciliation amplification storm).
const specHashAnnotation = "automotive.sdv.cloud.redhat.com/spec-hash"

// computeSpecHash returns a hex-encoded SHA-256 of the JSON representation
// of obj. Because the object is always constructed deterministically by the
// operator, the hash is stable across reconciliation cycles.
func computeSpecHash(obj client.Object) string {
	data, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func (r *OperatorConfigReconciler) createOrUpdate(
	ctx context.Context,
	obj client.Object,
	_ *automotivev1alpha1.OperatorConfig,
) error {
	// Compute hash of the desired state before modifying annotations.
	desiredHash := computeSpecHash(obj)

	// Try to get the existing resource
	key := client.ObjectKeyFromObject(obj)
	existing := obj.DeepCopyObject().(client.Object)

	err := r.Get(ctx, key, existing)
	if err != nil {
		if errors.IsNotFound(err) {
			// Stamp hash annotation before creating
			if desiredHash != "" {
				setSpecHashAnnotation(obj, desiredHash)
			}
			return r.Create(ctx, obj)
		}
		return err
	}

	// Skip update if resource is marked as unmanaged
	if annotations := existing.GetAnnotations(); annotations != nil && annotations[unmanagedAnnotationKey] == unmanagedAnnotationTrue {
		r.Log.Info("Skipping update for unmanaged resource", "name", obj.GetName(), "kind", obj.GetObjectKind().GroupVersionKind().Kind)
		return nil
	}

	// Kubernetes makes roleRef immutable, so a changed roleRef means replacing the binding.
	if binding, ok := obj.(*rbacv1.ClusterRoleBinding); ok {
		current := existing.(*rbacv1.ClusterRoleBinding)
		if current.RoleRef != binding.RoleRef {
			if err := r.Delete(ctx, current, client.Preconditions{
				UID: &current.UID, ResourceVersion: &current.ResourceVersion,
			}); err != nil && !errors.IsNotFound(err) {
				return err
			}
			if desiredHash != "" {
				setSpecHashAnnotation(obj, desiredHash)
			}
			return r.Create(ctx, obj)
		}
	}

	// Skip update if the desired state hasn't changed
	if desiredHash != "" {
		if existingAnnotations := existing.GetAnnotations(); existingAnnotations != nil {
			if existingAnnotations[specHashAnnotation] == desiredHash {
				return nil
			}
		}
	}

	// Content changed — stamp the new hash and update
	if desiredHash != "" {
		setSpecHashAnnotation(obj, desiredHash)
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	return r.Update(ctx, obj)
}

func setSpecHashAnnotation(obj client.Object, hash string) {
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string)
	}
	annotations[specHashAnnotation] = hash
	obj.SetAnnotations(annotations)
}

func (r *OperatorConfigReconciler) deployOSBuilds(
	ctx context.Context,
	config *automotivev1alpha1.OperatorConfig,
) error {
	r.Log.Info("Starting OSBuilds deployment")

	// Deploy build-api (required for CLI access to builds)
	if err := r.deployBuildAPI(ctx, config); err != nil {
		return fmt.Errorf("failed to deploy build-api: %w", err)
	}

	// Convert OSBuildsConfig to BuildConfig for task generation
	var buildConfig *tasks.BuildConfig
	if config.Spec.OSBuilds != nil {
		buildConfig = &tasks.BuildConfig{
			UseMemoryVolumes:            config.Spec.OSBuilds.UseMemoryVolumes,
			MemoryVolumeSize:            config.Spec.OSBuilds.MemoryVolumeSize,
			PVCSize:                     config.Spec.OSBuilds.PVCSize,
			RuntimeClassName:            config.Spec.OSBuilds.RuntimeClassName,
			AutomotiveImageBuilderImage: config.Spec.GetImages().GetAutomotiveImageBuilderImage(),
			YQHelperImage:               config.Spec.GetImages().GetYQHelperImage(),
			HermetoImage:                config.Spec.GetImages().GetHermetoImage(),
			HermetoPrefetch:             config.Spec.OSBuilds.HermetoPrefetch,
			GitCloneImage:               config.Spec.GetImages().GetGitCloneImage(),
			BuildTimeoutMinutes:         config.Spec.OSBuilds.GetBuildTimeoutMinutes(),
			FlashTimeoutMinutes:         config.Spec.OSBuilds.GetFlashTimeoutMinutes(),
			DefaultLeaseDuration:        config.Spec.Jumpstarter.GetDefaultLeaseDuration(),
			UsePVCScratchVolumes:        config.Spec.OSBuilds.GetUsePVCScratchVolumes(),
		}
		if config.Spec.OSBuilds.Certificates != nil && config.Spec.OSBuilds.Certificates.TrustedCABundle != nil {
			buildConfig.TrustedCABundleKind = config.Spec.OSBuilds.Certificates.TrustedCABundle.Kind
			buildConfig.TrustedCABundleName = config.Spec.OSBuilds.Certificates.TrustedCABundle.Name
		}
		if config.Spec.OSBuilds.TaskBundleRef != "" {
			buildConfig.TaskBundleRef = config.Spec.OSBuilds.TaskBundleRef
		}

		controllerutils.ApplyOCIVolumesConfig(buildConfig, &config.Spec)
	}

	// Create target defaults ConfigMap (architecture, partition rules, etc.)
	if err := r.createOrUpdateTargetDefaults(ctx, config); err != nil {
		r.Log.Error(err, "Failed to create target defaults ConfigMap")
		return fmt.Errorf("failed to create target defaults ConfigMap: %w", err)
	}

	// Generate and deploy Tekton tasks
	tektonTasks := []*tektonv1.Task{ //nolint:prealloc // sealed tasks appended below
		tasks.GenerateBuildAutomotiveImageTask(config.Namespace, buildConfig, ""),
		tasks.GeneratePushArtifactRegistryTask(config.Namespace, buildConfig),
		tasks.GeneratePushArtifactS3Task(config.Namespace, buildConfig),
		tasks.GenerateFlashTask(config.Namespace, buildConfig),
		tasks.GenerateGitSourceTask(config.Namespace, buildConfig),
		tasks.GenerateGitSourceDiscoveryTask(config.Namespace, buildConfig),
	}
	tektonTasks = append(tektonTasks, tasks.GenerateSealedTasks(config.Namespace, buildConfig)...)

	for _, task := range tektonTasks {
		task.Labels["automotive.sdv.cloud.redhat.com/managed-by"] = config.Name

		if err := controllerutil.SetControllerReference(config, task, r.Scheme); err != nil {
			return fmt.Errorf("failed to set controller reference on task: %w", err)
		}

		if err := r.createOrUpdateTask(ctx, task); err != nil {
			r.Log.Error(err, "Failed to create/update Task", "task", task.Name)
			return fmt.Errorf("failed to create/update task %s: %w", task.Name, err)
		}

		r.Log.Info("Task created/updated successfully", "name", task.Name)
	}

	// Generate and deploy Tekton pipeline
	pipeline := tasks.GenerateTektonPipeline("automotive-build-pipeline", config.Namespace, buildConfig)
	pipeline.Labels["automotive.sdv.cloud.redhat.com/managed-by"] = config.Name

	if err := controllerutil.SetControllerReference(config, pipeline, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference on pipeline: %w", err)
	}

	if err := r.createOrUpdatePipeline(ctx, pipeline); err != nil {
		r.Log.Error(err, "Failed to create/update Pipeline")
		return fmt.Errorf("failed to create/update pipeline: %w", err)
	}

	if err := r.deployBuildIdentity(ctx, config); err != nil {
		return err
	}

	// Deploy workspace infrastructure (ServiceAccount + SCC binding)
	if err := r.deployWorkspaceInfra(ctx, config); err != nil {
		return fmt.Errorf("failed to deploy workspace infrastructure: %w", err)
	}

	r.Log.Info("OSBuilds deployment completed successfully")
	return nil
}

func (r *OperatorConfigReconciler) createOrUpdateTargetDefaults(ctx context.Context, owner *automotivev1alpha1.OperatorConfig) error {
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "aib-target-defaults",
			Namespace: owner.Namespace,
		},
		Data: map[string]string{
			"target-defaults.yaml": targetDefaultsYAML,
		},
	}

	if err := controllerutil.SetControllerReference(owner, configMap, r.Scheme); err != nil {
		return fmt.Errorf("failed to set controller reference: %w", err)
	}

	// Only create the ConfigMap if it doesn't exist; never overwrite user changes
	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, client.ObjectKeyFromObject(configMap), existing)
	if err != nil {
		if errors.IsNotFound(err) {
			return r.Create(ctx, configMap)
		}
		return err
	}

	return nil
}

func (r *OperatorConfigReconciler) cleanupOSBuilds(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	r.Log.Info("Cleaning up OSBuilds resources")

	// Delete target defaults ConfigMap
	configMap := &corev1.ConfigMap{}
	configMap.Name = "aib-target-defaults"
	configMap.Namespace = config.Namespace
	if err := r.Delete(ctx, configMap); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete target defaults ConfigMap: %w", err)
	}
	r.Log.Info("Target defaults ConfigMap deleted")

	// Delete Tekton tasks. Without Tekton, the cluster serves no Task or
	// Pipeline kind, so there is nothing to delete.
	taskNames := []string{
		"build-automotive-image", "push-artifact-registry", "push-artifact-s3", "prepare-builder", "flash-image",
		tasks.GitSourceTaskName, tasks.GitSourceDiscoveryTaskName,
		"sealed-prepare-reseal", "sealed-reseal", "sealed-extract-for-signing", "sealed-inject-signed",
	}
	for _, taskName := range taskNames {
		task := &tektonv1.Task{}
		task.Name = taskName
		task.Namespace = config.Namespace
		if err := r.Delete(ctx, task); err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
			return fmt.Errorf("failed to delete task %s: %w", taskName, err)
		}
		r.Log.Info("Task deleted", "name", taskName)
	}

	// Delete Tekton pipeline
	pipeline := &tektonv1.Pipeline{}
	pipeline.Name = "automotive-build-pipeline"
	pipeline.Namespace = config.Namespace
	if err := r.Delete(ctx, pipeline); err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
		return fmt.Errorf("failed to delete pipeline: %w", err)
	}
	r.Log.Info("Pipeline deleted")

	// Cleanup build-api
	if err := r.cleanupBuildAPI(ctx, config); err != nil {
		return fmt.Errorf("failed to cleanup build-api: %w", err)
	}

	if err := r.cleanupBuildIdentity(ctx, config); err != nil {
		return err
	}

	// Cleanup workspace infrastructure
	if err := r.cleanupWorkspaceInfra(ctx, config); err != nil {
		return fmt.Errorf("failed to cleanup workspace infrastructure: %w", err)
	}

	r.Log.Info("OSBuilds cleanup completed successfully")
	return nil
}

// deployBuildIdentity reconciles the ServiceAccounts that build pods and
// minted registry tokens run as, and the policy that limits build pods to
// reporting their own progress.
func (r *OperatorConfigReconciler) deployBuildIdentity(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	objects := []client.Object{
		r.buildBuildServiceAccount(config.Namespace),
		r.buildRegistryServiceAccount(automotivev1alpha1.RegistryServiceAccountName, config.Namespace),
		r.buildRegistryServiceAccount(automotivev1alpha1.RegistryPullServiceAccountName, config.Namespace),
		r.buildBuildPodPatchPolicy(config.Namespace),
		r.buildBuildPodPatchPolicyBinding(config.Namespace),
	}
	// On OpenShift, bind the build SA to the privileged SCC for build pods
	openShift := r.detectOpenShift(ctx, config.Namespace)
	if openShift {
		objects = append(objects, r.buildBuildSCCClusterRole(), r.buildBuildSCCRoleBinding(config.Namespace))
	}
	for _, obj := range objects {
		if err := r.createOrUpdate(ctx, obj, config); err != nil {
			return fmt.Errorf("failed to create/update %T %s: %w", obj, obj.GetName(), err)
		}
	}
	if !openShift {
		return nil
	}
	// Build pods push the builder cache as ado-build, which can push to an
	// ImageStream but not create one. Create it once and never update it: it
	// holds the cached builder images.
	stream := &imagev1.ImageStream{ObjectMeta: metav1.ObjectMeta{
		Name:      tasks.BuilderCacheStreamName,
		Namespace: config.Namespace,
		Labels: map[string]string{
			"app.kubernetes.io/name":      "automotive-dev-operator",
			"app.kubernetes.io/component": "build",
			"app.kubernetes.io/part-of":   "automotive-dev-operator",
		},
	}}
	if err := r.Create(ctx, stream); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("failed to create builder cache ImageStream: %w", err)
	}
	return nil
}

// deployWorkloadAccountsPolicy reconciles the policy that limits which
// accounts the build controller and the build API may run workloads as. Both
// are static Deployments whose roles let them create Pods and Secrets whether
// or not OS builds are enabled, so it is deployed whatever OS builds says and
// removed only with the OperatorConfig.
func (r *OperatorConfigReconciler) deployWorkloadAccountsPolicy(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	for _, obj := range []client.Object{
		r.buildWorkloadAccountsPolicy(config.Namespace),
		r.buildWorkloadAccountsPolicyBinding(config.Namespace),
	} {
		if err := r.createOrUpdate(ctx, obj, config); err != nil {
			return fmt.Errorf("failed to create/update %T %s: %w", obj, obj.GetName(), err)
		}
	}
	return nil
}

// cleanupWorkloadAccountsPolicy deletes the cluster-scoped objects
// deployWorkloadAccountsPolicy creates, which namespace deletion would not
// remove.
func (r *OperatorConfigReconciler) cleanupWorkloadAccountsPolicy(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	name := workloadAccountsPolicyName(config.Namespace)
	for _, obj := range []client.Object{
		&admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: name}},
		&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}},
	} {
		if err := r.Delete(ctx, obj); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete %T %s: %w", obj, obj.GetName(), err)
		}
	}
	return nil
}

// cleanupBuildIdentity deletes what deployBuildIdentity creates, including
// the cluster-scoped policy objects that namespace deletion would not remove.
// It keeps the builder cache ImageStream and the images cached in it, and the
// sccPrivilegedRoleName ClusterRole: installs in other namespaces bind to it.
// The ClusterRole stays after the last install unless the README's manual
// steps remove it; with no RoleBinding left, it grants nothing.
func (r *OperatorConfigReconciler) cleanupBuildIdentity(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	policyName := buildPodPatchPolicyName(config.Namespace)
	for _, obj := range []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: automotivev1alpha1.BuildServiceAccountName, Namespace: config.Namespace}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: automotivev1alpha1.RegistryServiceAccountName, Namespace: config.Namespace}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: automotivev1alpha1.RegistryPullServiceAccountName, Namespace: config.Namespace}},
		&admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: policyName}},
		&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: policyName}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pipelineSCCBindingName, Namespace: config.Namespace}},
	} {
		if err := r.Delete(ctx, obj); err != nil && !errors.IsNotFound(err) {
			return fmt.Errorf("failed to delete %T %s: %w", obj, obj.GetName(), err)
		}
	}
	return nil
}

func (r *OperatorConfigReconciler) deployWorkspaceInfra(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	r.Log.Info("Deploying workspace infrastructure")

	// Create ServiceAccount for workspace pods
	sa := r.buildWorkspaceServiceAccount(config.Namespace)
	if err := r.createOrUpdate(ctx, sa, config); err != nil {
		return fmt.Errorf("failed to create/update workspace service account: %w", err)
	}

	// On OpenShift, create a custom SCC for workspace pods
	if r.detectOpenShift(ctx, config.Namespace) {
		scc := r.buildWorkspaceSCC()
		if err := r.createOrUpdate(ctx, scc, config); err != nil {
			return fmt.Errorf("failed to create/update workspace SCC: %w", err)
		}

		clusterRole := r.buildWorkspaceSCCClusterRole()
		if err := r.createOrUpdate(ctx, clusterRole, config); err != nil {
			return fmt.Errorf("failed to create/update workspace SCC cluster role: %w", err)
		}

		roleBinding := r.buildWorkspaceSCCRoleBinding(config.Namespace)
		if err := r.createOrUpdate(ctx, roleBinding, config); err != nil {
			return fmt.Errorf("failed to create/update workspace SCC role binding: %w", err)
		}
	}

	r.Log.Info("Workspace infrastructure deployed successfully")
	return nil
}

// cleanupWorkspaceInfra deletes the workspace objects in config's namespace.
// It keeps the workspace SCC and its ClusterRole: installs in other namespaces
// bind to them. They stay after the last install unless the README's manual
// steps remove them; with no RoleBinding left, nothing can use them.
func (r *OperatorConfigReconciler) cleanupWorkspaceInfra(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	r.Log.Info("Cleaning up workspace infrastructure")

	sa := &corev1.ServiceAccount{}
	sa.Name = workspaceServiceAccountName
	sa.Namespace = config.Namespace
	if err := r.Delete(ctx, sa); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete workspace service account: %w", err)
	}

	roleBinding := &rbacv1.RoleBinding{}
	roleBinding.Name = workspaceServiceAccountName + "-privileged"
	roleBinding.Namespace = config.Namespace
	if err := r.Delete(ctx, roleBinding); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete workspace SCC role binding: %w", err)
	}

	r.Log.Info("Workspace infrastructure cleanup completed")
	return nil
}

func (r *OperatorConfigReconciler) reconcileMonitoring(ctx context.Context, config *automotivev1alpha1.OperatorConfig) (bool, error) {
	if config.Spec.Monitoring != nil && config.Spec.Monitoring.Enabled {
		deployed, err := r.deployServiceMonitor(ctx, config)
		if err != nil {
			r.Log.Error(err, "Failed to deploy ServiceMonitor")
			return false, fmt.Errorf("failed to deploy ServiceMonitor: %w", err)
		}
		if config.Status.MonitoringEnabled != deployed {
			config.Status.MonitoringEnabled = deployed
			return true, nil
		}
		return false, nil
	}

	if err := r.cleanupServiceMonitor(ctx, config); err != nil {
		r.Log.Error(err, "Failed to cleanup ServiceMonitor")
		return false, fmt.Errorf("failed to cleanup ServiceMonitor: %w", err)
	}
	if config.Status.MonitoringEnabled {
		config.Status.MonitoringEnabled = false
		return true, nil
	}
	return false, nil
}

func (r *OperatorConfigReconciler) deployServiceMonitor(ctx context.Context, config *automotivev1alpha1.OperatorConfig) (bool, error) {
	// The token controller fills the Secret only once its ServiceAccount exists.
	if err := r.createOrUpdate(ctx, r.buildMetricsScraperServiceAccount(config.Namespace), config); err != nil {
		return false, fmt.Errorf("failed to create/update metrics scraper service account: %w", err)
	}

	tokenSecret := r.buildMetricsTokenSecret(config.Namespace)
	if err := r.createOrUpdate(ctx, tokenSecret, config); err != nil {
		return false, fmt.Errorf("failed to create/update metrics token secret: %w", err)
	}

	role := r.buildMetricsReaderRole(config.Namespace)
	if err := r.createOrUpdate(ctx, role, config); err != nil {
		return false, fmt.Errorf("failed to create/update metrics reader role: %w", err)
	}

	binding := r.buildMetricsReaderRoleBinding(config.Namespace)
	if err := r.createOrUpdate(ctx, binding, config); err != nil {
		return false, fmt.Errorf("failed to create/update metrics reader role binding: %w", err)
	}

	clusterBinding := r.buildMetricsReaderClusterRoleBinding(config.Namespace)
	if err := r.createOrUpdate(ctx, clusterBinding, config); err != nil {
		return false, fmt.Errorf("failed to create/update metrics reader cluster role binding: %w", err)
	}
	if err := r.deleteLegacyMetricsReaderBinding(ctx, config.Namespace); err != nil {
		return false, err
	}

	sm := r.buildServiceMonitor(config.Namespace, config.Spec.Monitoring)
	if err := r.createOrUpdate(ctx, sm, config); err != nil {
		if apimeta.IsNoMatchError(err) {
			r.Log.Info("ServiceMonitor CRD not available, skipping (install Prometheus Operator to enable)")
			return false, nil
		}
		return false, fmt.Errorf("failed to create/update ServiceMonitor: %w", err)
	}
	return true, nil
}

func (r *OperatorConfigReconciler) cleanupServiceMonitor(ctx context.Context, config *automotivev1alpha1.OperatorConfig) error {
	sm := &unstructured.Unstructured{}
	sm.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   "monitoring.coreos.com",
		Version: "v1",
		Kind:    "ServiceMonitor",
	})
	sm.SetName(serviceMonitorName)
	sm.SetNamespace(config.Namespace)
	if err := r.Delete(ctx, sm); err != nil && !errors.IsNotFound(err) && !apimeta.IsNoMatchError(err) {
		return fmt.Errorf("failed to delete ServiceMonitor: %w", err)
	}

	secret := &corev1.Secret{}
	secret.Name = serviceMonitorTokenSecret
	secret.Namespace = config.Namespace
	if err := r.Delete(ctx, secret); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete metrics token secret: %w", err)
	}

	role := &rbacv1.Role{}
	role.Name = metricsReaderRoleName
	role.Namespace = config.Namespace
	if err := r.Delete(ctx, role); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete metrics reader role: %w", err)
	}

	binding := &rbacv1.RoleBinding{}
	binding.Name = metricsReaderRoleName
	binding.Namespace = config.Namespace
	if err := r.Delete(ctx, binding); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete metrics reader role binding: %w", err)
	}

	clusterBinding := &rbacv1.ClusterRoleBinding{}
	clusterBinding.Name = metricsReaderBindingName(config.Namespace)
	if err := r.Delete(ctx, clusterBinding); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete metrics reader cluster role binding: %w", err)
	}
	if err := r.deleteLegacyMetricsReaderBinding(ctx, config.Namespace); err != nil {
		return err
	}

	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: metricsScraperServiceAccountName, Namespace: config.Namespace}}
	if err := r.Delete(ctx, sa); err != nil && !errors.IsNotFound(err) {
		return fmt.Errorf("failed to delete metrics scraper service account: %w", err)
	}
	return nil
}

// deleteLegacyMetricsReaderBinding deletes the ClusterRoleBinding earlier
// versions gave every install under one name, once it binds only this
// install's scraper. Installs overwrote each other's subject, so a binding
// for another namespace's scraper belongs to that install, and an unmanaged
// one to the user.
func (r *OperatorConfigReconciler) deleteLegacyMetricsReaderBinding(ctx context.Context, namespace string) error {
	binding := &rbacv1.ClusterRoleBinding{}
	if err := r.Get(ctx, client.ObjectKey{Name: legacyMetricsReaderBindingName}, binding); err != nil {
		if errors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to get legacy metrics reader cluster role binding: %w", err)
	}
	if binding.Annotations[unmanagedAnnotationKey] == unmanagedAnnotationTrue {
		return nil
	}
	for _, subject := range binding.Subjects {
		if subject.Namespace != namespace {
			return nil
		}
	}
	// The preconditions keep a binding another install rewrote since the Get.
	err := r.Delete(ctx, binding, client.Preconditions{UID: &binding.UID, ResourceVersion: &binding.ResourceVersion})
	if err != nil && !errors.IsNotFound(err) && !errors.IsConflict(err) {
		return fmt.Errorf("failed to delete legacy metrics reader cluster role binding: %w", err)
	}
	return nil
}

func (r *OperatorConfigReconciler) createOrUpdateTask(ctx context.Context, task *tektonv1.Task) error {
	return r.createOrUpdate(ctx, task, nil)
}

func (r *OperatorConfigReconciler) createOrUpdatePipeline(ctx context.Context, pipeline *tektonv1.Pipeline) error {
	return r.createOrUpdate(ctx, pipeline, nil)
}

// SetupWithManager sets up the controller with the Manager.
func (r *OperatorConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&automotivev1alpha1.OperatorConfig{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.ServiceAccount{})
	// The optional Tekton components are only watched when the cluster serves
	// their kinds; a watch on an absent CRD would keep the manager from starting.
	installed, err := controllerutils.TektonInstalled(mgr.GetRESTMapper(), "Task", "Pipeline")
	if err != nil {
		return err
	}
	if installed {
		b = b.Owns(&tektonv1.Task{}).Owns(&tektonv1.Pipeline{})
	} else {
		mgr.GetLogger().Info("Tekton is not installed; the OperatorConfig controller will not watch its components")
		if err := controllerutils.WatchForTekton(mgr); err != nil {
			return err
		}
	}
	b = b.WatchesRawSource(startupRequest(controllerutils.OperatorNamespace()))
	return b.Complete(r)
}

// startupRequest requests one reconcile in namespace when the controller
// starts. A reconcile that finds no OperatorConfig cleans up, but nothing else
// requests one for an OperatorConfig deleted while the operator was down once
// garbage collection has removed its owned objects.
func startupRequest(namespace string) source.Source {
	return source.Func(func(_ context.Context, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
		// The name every install uses. If it is absent, so is the cleanup's
		// guard: another OperatorConfig in the namespace makes it a no-op.
		queue.Add(reconcile.Request{NamespacedName: client.ObjectKey{Namespace: namespace, Name: "config"}})
		return nil
	})
}
