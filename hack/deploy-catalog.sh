#!/bin/bash
set -e

# Global variables
SAVED_CONFIG=""
ORIG_CATALOGSOURCE=""
ORIG_KUSTOMIZATION=""

# Cleanup function for error handling
cleanup() {
    local exit_code=$?
    if [ "$exit_code" != "0" ] && [ "$KEEP_CONFIG" = true ] && [ -n "$SAVED_CONFIG" ] && [ -f "$SAVED_CONFIG" ]; then
        echo ""
        echo "==================== ERROR CLEANUP ===================="
        echo "⚠ Script failed, but OperatorConfig was saved to:"
        echo "  $SAVED_CONFIG"
        echo ""
        echo "To manually restore your configuration later:"
        echo "  # Option 1: Direct apply (may have metadata conflicts)"
        echo "  oc apply -f \"$SAVED_CONFIG\""
        echo ""
        echo "  # Option 2: Clean apply with yq (recommended)"
        echo "  yq eval 'del(.items[].metadata.resourceVersion, .items[].metadata.uid, .items[].metadata.creationTimestamp, .items[].metadata.generation, .items[].metadata.managedFields, .items[].status)' \"$SAVED_CONFIG\" | oc apply -f -"
        echo ""
        echo "Or copy to a safe location before next deployment attempt:"
        echo "  cp \"$SAVED_CONFIG\" ~/my-operatorconfig.yaml"
        echo "========================================================"
    fi

    # Restore git-tracked files modified during build
    if [ -n "$ORIG_CATALOGSOURCE" ] && [ -f "$ORIG_CATALOGSOURCE" ]; then
        cp "$ORIG_CATALOGSOURCE" catalogsource.yaml
        rm -f "$ORIG_CATALOGSOURCE"
    fi
    if [ -n "$ORIG_KUSTOMIZATION" ] && [ -f "$ORIG_KUSTOMIZATION" ]; then
        cp "$ORIG_KUSTOMIZATION" config/manager/kustomization.yaml
        rm -f "$ORIG_KUSTOMIZATION"
    fi
}

# Set up error handler
trap cleanup EXIT

# Usage help
show_help() {
    cat << EOF
Usage: $0 [COMMAND]

Commands:
  (default)   Full redeploy: uninstall existing operator, build, and install
  uninstall   Uninstall the operator only
  build       Build and push images only (no install)
  help        Show this help message

Flags:
  -y, --yes        Skip confirmation prompt
  --keep-config    Save and restore OperatorConfig during redeploy
                   (backup saved to /tmp/operatorconfig-backup-YYYYMMDD-HHMMSS.yaml)

Examples:
  $0              # Full redeploy (most common)
  $0 uninstall    # Just uninstall
  $0 build        # Just build images
  $0 -y           # Full redeploy, skip confirmation
  $0 -y --keep-config  # Redeploy preserving OperatorConfig
EOF
    exit 0
}

# Parse command and flags
SKIP_CONFIRM=false
KEEP_CONFIG=false
COMMAND=""
for arg in "$@"; do
    case "$arg" in
        -y|--yes)
            SKIP_CONFIRM=true
            ;;
        --keep-config)
            KEEP_CONFIG=true
            ;;
        help|-h|--help)
            show_help
            ;;
        uninstall|build|redeploy)
            COMMAND="$arg"
            ;;
        *)
            echo "Unknown argument: $arg"
            echo "Run '$0 help' for usage"
            exit 1
            ;;
    esac
done
COMMAND="${COMMAND:-redeploy}"

# Confirm before destructive operations (redeploy, uninstall)
if [ "$COMMAND" != "build" ] && [ "$SKIP_CONFIRM" = false ]; then
    CLUSTER_URL=$(oc whoami --show-server 2>/dev/null || echo "unknown")
    CLUSTER_USER=$(oc whoami 2>/dev/null || echo "unknown")
    echo ""
    echo "  Cluster: ${CLUSTER_URL}"
    echo "  User:    ${CLUSTER_USER}"
    echo "  Action:  ${COMMAND}"
    echo ""
    read -r -p "Proceed? [y/N] " response
    if [[ ! "$response" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
fi

# Configuration — read default from VERSION file
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION=${VERSION:-$(cat "$SCRIPT_DIR/../VERSION" 2>/dev/null || echo "0.0.0")}
NAMESPACE=${NAMESPACE:-automotive-dev-operator-system}
CATALOG_NAME=${CATALOG_NAME:-automotive-dev-operator-catalog}

# Detect OpenShift internal registry
echo "Detecting OpenShift internal registry..."
INTERNAL_REGISTRY=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}' 2>/dev/null || echo "")

if [ -z "$INTERNAL_REGISTRY" ]; then
    echo "Internal registry route not found. Creating it..."
    oc patch configs.imageregistry.operator.openshift.io/cluster --patch '{"spec":{"defaultRoute":true}}' --type=merge

    echo "Waiting for registry route to be created..."
    for _ in {1..30}; do
        INTERNAL_REGISTRY=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}' 2>/dev/null || echo "")
        if [ -n "$INTERNAL_REGISTRY" ]; then
            break
        fi
        sleep 2
    done

    if [ -z "$INTERNAL_REGISTRY" ]; then
        echo "ERROR: Failed to get internal registry route"
        exit 1
    fi
fi

echo "Using OpenShift internal registry: ${INTERNAL_REGISTRY}"

REGISTRY=${REGISTRY:-${INTERNAL_REGISTRY}}
CATALOG_NAMESPACE=${CATALOG_NAMESPACE:-openshift-marketplace}

# Use 'latest' tag - Kubernetes defaults to imagePullPolicy: Always for latest
OPERATOR_TAG="latest"
OPERATOR_IMG="${REGISTRY}/${NAMESPACE}/automotive-dev-operator:${OPERATOR_TAG}"

BUNDLE_IMG="${REGISTRY}/${CATALOG_NAMESPACE}/automotive-dev-operator-bundle:v${VERSION}"
CATALOG_IMG="${REGISTRY}/${CATALOG_NAMESPACE}/${CATALOG_NAME}:v${VERSION}"
CONTAINER_TOOL=${CONTAINER_TOOL:-podman}

uninstall_operator() {
    echo "=========================================="
    echo "Uninstalling existing operator"
    echo "=========================================="

    # Save OperatorConfig if --keep-config was specified
    if [ "$KEEP_CONFIG" = true ]; then
        echo "Saving OperatorConfig CRs..."

        # Check if any OperatorConfig exists first
        if oc get operatorconfig -n ${NAMESPACE} --no-headers 2>/dev/null | grep -q .; then
            SAVED_CONFIG="/tmp/operatorconfig-backup-$(date +%Y%m%d-%H%M%S).yaml"
            if oc get operatorconfig -n ${NAMESPACE} -o yaml > "$SAVED_CONFIG" 2>/dev/null; then
                echo "  ✓ Saved to $SAVED_CONFIG"
            else
                echo "  ✗ Failed to save OperatorConfig"
                rm -f "$SAVED_CONFIG"
                SAVED_CONFIG=""
            fi
        else
            echo "  ℹ No OperatorConfig found to save"
            SAVED_CONFIG=""
        fi
    fi

    echo "Removing finalizers from OperatorConfig CRs..."
    for oc_name in $(oc get operatorconfig -n ${NAMESPACE} -o name 2>/dev/null); do
        oc patch ${oc_name} -n ${NAMESPACE} --type=merge -p '{"metadata":{"finalizers":[]}}' 2>/dev/null || true
    done
    echo "Deleting OperatorConfig CRs..."
    oc delete operatorconfig --all -n ${NAMESPACE} --ignore-not-found=true --timeout=10s 2>/dev/null || true

    echo "Deleting subscription (if exists)..."
    oc delete subscriptions.operators.coreos.com automotive-dev-operator -n ${NAMESPACE} --ignore-not-found=true

    echo "Deleting automotive-dev-operator CSVs only..."
    for csv_name in $(oc get csv -n "${NAMESPACE}" -o name 2>/dev/null | grep '^clusterserviceversion\.operators\.coreos\.com/automotive-dev-operator\.' || true); do
        oc delete "$csv_name" -n "${NAMESPACE}" --ignore-not-found=true
    done
    # Leave InstallPlans in place: plans for other operators may share this namespace.

    echo "Deleting operator-managed resources..."
    oc delete deployment ado-build-api ado-operator -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true
    oc delete service ado-build-api -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true
    oc delete route ado-build-api -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true
    oc delete serviceaccount ado-operator -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true
    oc delete secret ado-oauth-secrets -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true

    echo "Deleting build controller resources..."
    oc delete deployment ado-build-controller -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true
    oc delete serviceaccount ado-build-controller -n ${NAMESPACE} --ignore-not-found=true 2>/dev/null || true

    # Cluster-scoped, so neither OLM nor namespace deletion removes them, and the
    # operator may be gone before its own cleanup runs.
    echo "Deleting admission policies and metrics binding..."
    oc delete validatingadmissionpolicybinding,validatingadmissionpolicy "ado-build-pod-patch-${NAMESPACE}" "ado-workload-accounts-${NAMESPACE}" --ignore-not-found=true 2>/dev/null || true
    oc delete clusterrolebinding "ado-metrics-reader-${NAMESPACE}" --ignore-not-found=true 2>/dev/null || true
    # Earlier versions gave every install this one binding. As the operator does,
    # delete it only if it binds this namespace's scraper and is not unmanaged.
    # One read gives both, as "<unmanaged annotation>|<subject namespaces>".
    legacy_binding=$(oc get clusterrolebinding ado-metrics-reader \
        -o jsonpath='{.metadata.annotations.automotive\.sdv\.cloud\.redhat\.com/unmanaged}{"|"}{.subjects[*].namespace}' 2>/dev/null || true)
    if [ "${legacy_binding#*|}" = "${NAMESPACE}" ] && [ "${legacy_binding%%|*}" != "true" ]; then
        oc delete clusterrolebinding ado-metrics-reader --ignore-not-found=true 2>/dev/null || true
    fi

    # Every install shares these by name. Uninstall keeps them: an install
    # starting while this runs could lose objects it has just created.
    echo "Keeping cluster objects shared by all installs (ClusterRoles ado-build-privileged,"
    echo "ado-workspace-privileged and SCC ado-workspace-scc). To delete them after the last"
    echo "install, see \"Cluster-scoped objects\" in README.md."

    echo "Cleaning up legacy kustomize RBAC (pre-OLM)..."
    oc delete clusterrole ado-manager-role --ignore-not-found=true 2>/dev/null || true
    oc delete clusterrolebinding ado-manager-rolebinding --ignore-not-found=true 2>/dev/null || true
    oc delete clusterrolebinding ado-manager-cluster-rolebinding --ignore-not-found=true 2>/dev/null || true

    echo "Waiting for operator pods to terminate..."
    oc wait --for=delete pod -l control-plane=operator -n ${NAMESPACE} --timeout=60s 2>/dev/null || true
    oc wait --for=delete pod -l control-plane=build-controller -n ${NAMESPACE} --timeout=60s 2>/dev/null || true

    echo "Deleting CatalogSource to force catalog refresh..."
    oc delete catalogsource ${CATALOG_NAME} -n ${CATALOG_NAMESPACE} --ignore-not-found=true
    echo "Waiting for catalog pod to terminate..."
    oc wait --for=delete pod -l olm.catalogSource=${CATALOG_NAME} -n ${CATALOG_NAMESPACE} --timeout=60s 2>/dev/null || true

    echo "Operator uninstall complete."
    echo ""
}

# Handle uninstall command
if [ "$COMMAND" = "uninstall" ]; then
    uninstall_operator
    echo "Done."
    exit 0
fi

# For redeploy, uninstall first
if [ "$COMMAND" = "redeploy" ]; then
    uninstall_operator
fi

echo "=========================================="
echo "Building and Deploying Operator Catalog"
echo "=========================================="
echo "Version: ${VERSION}"
echo "Operator Namespace: ${NAMESPACE}"
echo "Catalog Namespace: ${CATALOG_NAMESPACE}"
echo "Registry: ${REGISTRY}"
echo "Operator Image: ${OPERATOR_IMG}"
echo "Bundle Image: ${BUNDLE_IMG}"
echo "Catalog Image: ${CATALOG_IMG}"
echo "=========================================="

echo ""
echo "Saving originals of git-tracked files modified during build..."
ORIG_CATALOGSOURCE=$(mktemp /tmp/catalogsource-orig.XXXXXX)
if ! cp catalogsource.yaml "$ORIG_CATALOGSOURCE"; then
    rm -f "$ORIG_CATALOGSOURCE"; ORIG_CATALOGSOURCE=""; exit 1
fi
ORIG_KUSTOMIZATION=$(mktemp /tmp/kustomization-orig.XXXXXX)
if ! cp config/manager/kustomization.yaml "$ORIG_KUSTOMIZATION"; then
    rm -f "$ORIG_KUSTOMIZATION"; ORIG_KUSTOMIZATION=""; exit 1
fi

echo ""
echo "Ensuring push permissions..."
oc policy add-role-to-user system:image-pusher "$(oc whoami)" -n ${NAMESPACE} 2>/dev/null || true
oc policy add-role-to-user system:image-pusher "$(oc whoami)" -n ${CATALOG_NAMESPACE} 2>/dev/null || true

echo ""
echo "Logging in to OpenShift registry..."
${CONTAINER_TOOL} login -u "$(oc whoami)" -p "$(oc whoami -t)" ${REGISTRY} --tls-verify=false

echo ""
echo "Ensuring namespace ${NAMESPACE} exists..."
oc create namespace ${NAMESPACE} --dry-run=client -o yaml | oc apply -f -

echo ""
echo "Detecting cluster architectures..."
CLUSTER_ARCHS=$(oc get nodes -o jsonpath='{.items[*].status.nodeInfo.architecture}' 2>/dev/null | tr ' ' '\n' | sort -u | tr '\n' ' ')
echo "Found architectures: ${CLUSTER_ARCHS}"

# Build multi-arch manifest if cluster has multiple architectures
read -ra ARCHS_ARRAY <<< "${CLUSTER_ARCHS}"
if [ ${#ARCHS_ARRAY[@]} -gt 1 ]; then
    echo ""
    echo "Multi-arch cluster detected. Building for all architectures..."

    # Build and push each architecture
    for arch in "${ARCHS_ARRAY[@]}"; do
        echo ""
        echo "Building for linux/${arch}..."
        ${CONTAINER_TOOL} buildx build -f Dockerfile --platform "linux/${arch}" --load -t "${OPERATOR_IMG}-${arch}" .
        echo "Pushing ${OPERATOR_IMG}-${arch}..."
        ${CONTAINER_TOOL} push "${OPERATOR_IMG}-${arch}" --tls-verify=false
    done

    echo ""
    echo "Creating multi-arch manifest..."
    # Remove any existing manifest or image with this name
    ${CONTAINER_TOOL} manifest rm "${OPERATOR_IMG}" 2>/dev/null || true
    ${CONTAINER_TOOL} rmi "${OPERATOR_IMG}" 2>/dev/null || true

    MANIFEST_ARGS=()
    for arch in "${ARCHS_ARRAY[@]}"; do
        MANIFEST_ARGS+=("${OPERATOR_IMG}-${arch}")
    done
    ${CONTAINER_TOOL} manifest create "${OPERATOR_IMG}" "${MANIFEST_ARGS[@]}"
    ${CONTAINER_TOOL} manifest push "${OPERATOR_IMG}" --tls-verify=false
else
    BUILD_PLATFORM="linux/${ARCHS_ARRAY[0]}"
    echo "Single architecture cluster. Building for: ${BUILD_PLATFORM}"

    echo ""
    echo "Building operator image..."
    make docker-build IMG=${OPERATOR_IMG} BUILD_PLATFORM=${BUILD_PLATFORM}

    echo ""
    echo "Pushing operator image..."
    ${CONTAINER_TOOL} push ${OPERATOR_IMG} --tls-verify=false
fi

echo ""
echo "Generating bundle..."
make bundle IMG=${OPERATOR_IMG} VERSION=${VERSION}

echo ""
echo "Fixing image references in bundle to use internal registry..."
# The bundle generator uses the external registry route for container images,
# but pods can't authenticate to the external route. Replace ALL image references
# (both container images and env var values) with the internal service URL.
OPERATOR_IMG_INTERNAL="image-registry.openshift-image-registry.svc:5000/${NAMESPACE}/automotive-dev-operator:${OPERATOR_TAG}"
sed -i.bak "s|${REGISTRY}/${NAMESPACE}/automotive-dev-operator:${OPERATOR_TAG}|${OPERATOR_IMG_INTERNAL}|g" bundle/manifests/automotive-dev-operator.clusterserviceversion.yaml
# Also fix the legacy controller:latest pattern if it exists
sed -i.bak "s|value: controller:latest|value: ${OPERATOR_IMG_INTERNAL}|g" bundle/manifests/automotive-dev-operator.clusterserviceversion.yaml
rm -f bundle/manifests/automotive-dev-operator.clusterserviceversion.yaml.bak

echo ""
echo "Building bundle image..."
make bundle-build BUNDLE_IMG=${BUNDLE_IMG}

echo ""
echo "Pushing bundle image to OpenShift registry..."
${CONTAINER_TOOL} push ${BUNDLE_IMG} --tls-verify=false

echo ""
echo "Ensuring opm is available..."
if [ ! -f "./bin/opm" ]; then
    echo "opm not found, downloading..."
    make opm
fi

echo ""
echo "Regenerating catalog..."
BUNDLE_IMG_INTERNAL="image-registry.openshift-image-registry.svc:5000/${CATALOG_NAMESPACE}/automotive-dev-operator-bundle:v${VERSION}"
mkdir -p catalog
cat > catalog/automotive-dev-operator.yaml << EOF
---
defaultChannel: alpha
name: automotive-dev-operator
schema: olm.package
---
schema: olm.channel
package: automotive-dev-operator
name: alpha
entries:
  - name: automotive-dev-operator.v${VERSION}
---
EOF
./bin/opm render bundle/ --output yaml >> catalog/automotive-dev-operator.yaml

# Update bundle image reference to internal registry (handles both empty and existing image refs)
sed -i.bak "s|^image:.*|image: ${BUNDLE_IMG_INTERNAL}|g" catalog/automotive-dev-operator.yaml
rm -f catalog/automotive-dev-operator.yaml.bak

echo ""
echo "Building catalog image..."
if [ ${#ARCHS_ARRAY[@]} -gt 1 ]; then
    for arch in "${ARCHS_ARRAY[@]}"; do
        echo "Building catalog for linux/${arch}..."
        ${CONTAINER_TOOL} buildx build -f catalog.Dockerfile --platform "linux/${arch}" --load -t "${CATALOG_IMG}-${arch}" .
    done
    echo "Creating multi-arch catalog manifest..."
    ${CONTAINER_TOOL} manifest rm "${CATALOG_IMG}" 2>/dev/null || true
    ${CONTAINER_TOOL} rmi "${CATALOG_IMG}" 2>/dev/null || true
    CATALOG_MANIFEST_ARGS=()
    for arch in "${ARCHS_ARRAY[@]}"; do
        CATALOG_MANIFEST_ARGS+=("${CATALOG_IMG}-${arch}")
    done
    ${CONTAINER_TOOL} manifest create "${CATALOG_IMG}" "${CATALOG_MANIFEST_ARGS[@]}"
else
    ${CONTAINER_TOOL} buildx build -f catalog.Dockerfile --platform linux/${ARCHS_ARRAY[0]} --load -t ${CATALOG_IMG} .
fi

echo ""
echo "Pushing catalog image to OpenShift registry..."
if [ ${#ARCHS_ARRAY[@]} -gt 1 ]; then
    for arch in "${ARCHS_ARRAY[@]}"; do
        ${CONTAINER_TOOL} push "${CATALOG_IMG}-${arch}" --tls-verify=false
    done
    ${CONTAINER_TOOL} manifest push "${CATALOG_IMG}" --tls-verify=false
else
    ${CONTAINER_TOOL} push ${CATALOG_IMG} --tls-verify=false
fi

echo ""
echo "Updating CatalogSource manifest..."
CATALOG_IMG_INTERNAL="image-registry.openshift-image-registry.svc:5000/${CATALOG_NAMESPACE}/${CATALOG_NAME}:v${VERSION}"
sed -i.bak "s|image:.*|image: ${CATALOG_IMG_INTERNAL}|g" catalogsource.yaml
# Update metadata.name by pattern so repeated runs with different CATALOG_NAME keep working.
sed -i.bak "/^metadata:/,/^spec:/ s|^  name:.*|  name: ${CATALOG_NAME}|g" catalogsource.yaml
rm -f catalogsource.yaml.bak

echo ""
echo "Applying CatalogSource to OpenShift cluster..."
oc apply -f catalogsource.yaml -n ${CATALOG_NAMESPACE}

echo ""
echo "=========================================="
echo "Catalog Deployment Complete!"
echo "=========================================="
echo ""
echo "Your operator catalog has been deployed to OpenShift."
echo ""
echo "To view the catalog pods:"
echo "  oc get pods -n openshift-marketplace | grep automotive-dev-operator"
echo ""

# Install operator (for redeploy command)
if [ "$COMMAND" = "redeploy" ]; then
    echo ""
    echo "=========================================="
    echo "Installing Operator"
    echo "=========================================="

    echo ""
    echo "Waiting for catalog pod to be ready..."
    CATALOG_READY=false
    for _ in {1..60}; do
        # A terminating pod from the previous CatalogSource can still be listed.
        CATALOG_POD=$(oc get pods -n "${CATALOG_NAMESPACE}" -l "olm.catalogSource=${CATALOG_NAME}" \
            --sort-by=.metadata.creationTimestamp -o name 2>/dev/null | tail -n 1)
        if [ -n "$CATALOG_POD" ] && oc wait --for=condition=Ready "$CATALOG_POD" \
            -n "${CATALOG_NAMESPACE}" --timeout=5s; then
            CATALOG_READY=true
            break
        fi
        sleep 2
    done
    [ "$CATALOG_READY" = true ] || { echo "ERROR: CatalogSource pod did not become ready"; exit 1; }

    echo ""
    echo "Creating OperatorGroup..."
    oc apply -f config/samples/operatorgroup.yaml

    echo ""
    echo "Creating Subscription..."
    oc apply -f config/samples/subscription.yaml

    echo ""
    echo "Waiting for CSV to be installed..."
    for _ in {1..60}; do
        CSV=$(oc get csv -n ${NAMESPACE} -o name 2>/dev/null | grep automotive-dev-operator || echo "")
        if [ -n "$CSV" ]; then
            PHASE=$(oc get ${CSV} -n ${NAMESPACE} -o jsonpath='{.status.phase}' 2>/dev/null || echo "")
            echo "  CSV phase: ${PHASE}"
            if [ "$PHASE" = "Succeeded" ]; then
                break
            elif [ "$PHASE" = "Failed" ]; then
                echo "ERROR: CSV installation failed!"
                oc get ${CSV} -n ${NAMESPACE} -o jsonpath='{.status.message}'
                echo ""
                exit 1
            fi
        else
            echo "  Waiting for CSV to be created..."
        fi
        sleep 5
    done

    echo ""
    echo "Waiting for operator and build controller deployments to be available..."
    for _ in {1..30}; do
        if oc get deployment ado-operator ado-build-controller -n ${NAMESPACE} &>/dev/null; then
            oc wait --for=condition=Available deployment/ado-operator deployment/ado-build-controller -n ${NAMESPACE} --timeout=300s && break
        fi
        echo "  Deployment not yet created, checking pod status..."
        oc get pods -n ${NAMESPACE} 2>/dev/null | grep -v "^NAME" || true
        sleep 5
    done

    echo ""
    echo "Force-updating CRDs to ensure schema is current..."
    echo "(OLM may skip CRD updates for same-version reinstalls)"
    for crd in bundle/manifests/automotive.sdv.cloud.redhat.com_*.yaml; do
        echo "  Applying $(basename $crd)..."
        oc apply -f "$crd"
    done

    echo ""
    if [ "$KEEP_CONFIG" = true ] && [ -n "${SAVED_CONFIG:-}" ] && [ -s "$SAVED_CONFIG" ]; then
        echo "Restoring saved OperatorConfig from: $SAVED_CONFIG"

        # Check if yq is available for clean restoration
        if command -v yq &> /dev/null; then
            # Strip resourceVersion/uid/creationTimestamp so apply works cleanly
            if yq eval 'del(.items[].metadata.resourceVersion, .items[].metadata.uid, .items[].metadata.creationTimestamp, .items[].metadata.generation, .items[].metadata.managedFields, .items[].status)' "$SAVED_CONFIG" | oc apply -f -; then
                echo "  ✓ OperatorConfig restored successfully"
                rm -f "$SAVED_CONFIG"
            else
                echo "  ✗ Failed to restore OperatorConfig with yq, trying direct apply..."
                if oc apply -f "$SAVED_CONFIG"; then
                    echo "  ✓ OperatorConfig restored via direct apply"
                    rm -f "$SAVED_CONFIG"
                else
                    echo "  ✗ Failed to restore OperatorConfig"
                    echo "  ℹ Config preserved at: $SAVED_CONFIG"
                    echo "  ℹ You may need to manually edit and apply it"
                fi
            fi
        else
            echo "  ⚠ yq not found, attempting direct apply (may have metadata conflicts)..."
            if oc apply -f "$SAVED_CONFIG"; then
                echo "  ✓ OperatorConfig restored"
                rm -f "$SAVED_CONFIG"
            else
                echo "  ✗ Failed to restore OperatorConfig"
                echo "  ℹ Config preserved at: $SAVED_CONFIG"
                echo "  ℹ Install yq or manually edit the file to remove metadata fields"
            fi
        fi
    else
        if [ "$KEEP_CONFIG" = true ]; then
            echo "No saved OperatorConfig to restore, creating default..."
        else
            echo "Creating sample OperatorConfig..."
        fi
        oc apply -f config/samples/automotive_v1_operatorconfig.yaml
    fi

    echo ""
    echo "=========================================="
    echo "Installation Complete!"
    echo "=========================================="
    echo ""
    echo "The operator is now installed and configured."
    echo ""
    echo "To check operator status:"
    echo "  oc get pods -n ${NAMESPACE}"
    echo ""
    echo "To check OperatorConfig:"
    echo "  oc get operatorconfig -n ${NAMESPACE}"
    echo ""
fi
