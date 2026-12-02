#!/usr/bin/env bash
# Prepare Shipwright for the container-build e2e lane on Kind or OpenShift.
#
# Kind: installs upstream Shipwright and a buildah ClusterBuildStrategy.
# OpenShift: ensures OpenShift Builds (OLM) is installed and the buildah strategy
# exists (OpenShift Builds usually ships it; otherwise the upstream one is applied).
# Do not apply the upstream Shipwright release on OpenShift: it shares cluster-scoped
# resources with OpenShift Builds and would overwrite that install.
#
# SHIPWRIGHT_VERSION must stay on the same tag as github.com/shipwright-io/build
# in go.mod. A Renovate bump of the module should bump this default too.
#
# Usage: ./hack/e2e/setup-shipwright.sh
# Prerequisites: kubectl, curl, and a running cluster. Kind also needs jq and openssl.

set -euo pipefail

SHIPWRIGHT_VERSION="${SHIPWRIGHT_VERSION:-v0.21.5}"

# The strategy-managed-push sample honors registries-insecure (--tls-verify=false
# for Kind's HTTP registry). It is renamed to "buildah", the strategy the operator uses.
STRATEGY_URL="https://raw.githubusercontent.com/shipwright-io/build/${SHIPWRIGHT_VERSION}/samples/v1beta1/buildstrategy/buildah/buildstrategy_buildah_strategy_managed_push_cr.yaml"
RELEASE_URL="https://github.com/shipwright-io/build/releases/download/${SHIPWRIGHT_VERSION}/release.yaml"
WEBHOOK_CERT_URL="https://raw.githubusercontent.com/shipwright-io/build/${SHIPWRIGHT_VERSION}/hack/setup-webhook-cert.sh"

log_info()  { echo "[INFO]  $*"; }
log_error() { echo "[ERROR] $*" >&2; }

is_openshift() {
    local openshift_apis
    if ! openshift_apis="$(kubectl api-resources --api-group=config.openshift.io --no-headers 2>&1)"; then
        log_error "Cannot query the cluster: ${openshift_apis}"
        exit 1
    fi
    [ -n "$openshift_apis" ]
}

check_prerequisites() {
    local missing=()
    for cmd in kubectl curl; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        log_error "Missing required tools: ${missing[*]}"
        exit 1
    fi
}

check_kind_prerequisites() {
    local missing=()
    for cmd in jq openssl; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        log_error "Missing required tools for Kind: ${missing[*]}"
        exit 1
    fi
}

shipwright_crds_present() {
    kubectl get crd builds.shipwright.io &>/dev/null \
        && kubectl get crd buildruns.shipwright.io &>/dev/null
}

wait_for_shipwright_crds() {
    log_info "Waiting for Shipwright CRDs to be established"
    kubectl wait --for=condition=Established crd/builds.shipwright.io --timeout=3m
    kubectl wait --for=condition=Established crd/clusterbuildstrategies.shipwright.io --timeout=3m
    kubectl wait --for=condition=Established crd/buildruns.shipwright.io --timeout=3m
}

install_upstream_shipwright() {
    # --force-conflicts keeps a rerun working after setup-webhook-cert.sh patches
    # the CRD caBundles, which are then owned by a different field manager.
    log_info "Applying upstream Shipwright ${SHIPWRIGHT_VERSION}"
    kubectl apply --server-side --force-conflicts --filename "$RELEASE_URL"

    log_info "Installing webhook certificates from ${SHIPWRIGHT_VERSION}"
    curl -fsSL "$WEBHOOK_CERT_URL" | bash

    log_info "Waiting for Shipwright deployments"
    kubectl -n shipwright-build rollout status deploy/shipwright-build-controller --timeout=5m
    kubectl -n shipwright-build rollout status deploy/shipwright-build-webhook --timeout=5m
}

ensure_openshift_builds() {
    if shipwright_crds_present; then
        log_info "OpenShift Builds (Shipwright) already installed"
    else
        log_info "Installing OpenShift Builds (Shipwright) via OLM"

        kubectl apply -f - <<'EOF'
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: openshift-builds-operator
  namespace: openshift-operators
spec:
  channel: latest
  name: openshift-builds-operator
  source: redhat-operators
  sourceNamespace: openshift-marketplace
EOF

        log_info "Waiting for OpenShift Builds CSV to succeed"
        local csv_name="" csv_phase="" csv_snapshot=""
        local attempt
        for attempt in $(seq 1 90); do
            csv_name="$(kubectl get csv -n openshift-operators \
                -o jsonpath='{range .items[?(@.status.phase=="Succeeded")]}{.metadata.name}{"\n"}{end}' 2>/dev/null \
                | awk '/^openshift-builds-operator/{print; exit}' || true)"
            if [ -n "$csv_name" ]; then
                csv_phase="Succeeded"
                break
            fi

            csv_snapshot="$(kubectl get csv -n openshift-operators \
                -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}' 2>/dev/null || true)"
            csv_name="$(printf '%s\n' "$csv_snapshot" | awk -F'\t' '$1 ~ /^openshift-builds-operator/ {print $1; exit}')"
            csv_phase="$(printf '%s\n' "$csv_snapshot" | awk -F'\t' '$1 ~ /^openshift-builds-operator/ {print $2; exit}')"
            if [ "$csv_phase" = "Succeeded" ]; then
                break
            fi
            sleep 10
        done
        if [ "$csv_phase" != "Succeeded" ]; then
            log_error "OpenShift Builds CSV not ready (csv: ${csv_name:-unknown}, phase: ${csv_phase:-unknown})"
            exit 1
        fi

        log_info "Creating ShipwrightBuild CR"
        kubectl apply -f - <<'EOF'
apiVersion: operator.shipwright.io/v1alpha1
kind: ShipwrightBuild
metadata:
  name: openshift-builds
spec:
  targetNamespace: openshift-builds
EOF

        log_info "Waiting for Shipwright CRDs to appear"
        local crd
        for crd in builds.shipwright.io buildruns.shipwright.io; do
            for attempt in $(seq 1 30); do
                kubectl get crd "$crd" &>/dev/null && break
                sleep 5
            done
            if ! kubectl get crd "$crd" &>/dev/null; then
                log_error "Shipwright CRD $crd not found after 3 minutes"
                exit 1
            fi
        done
    fi

    # CRDs can exist without the controller (e.g. an interrupted install), so require it.
    # Its namespace varies by release (openshift-operators on OpenShift Builds 1.9).
    log_info "Waiting for OpenShift Builds controller rollout"
    local ns="" attempt
    for attempt in $(seq 1 30); do
        ns="$(kubectl get deploy --all-namespaces --field-selector metadata.name=shipwright-build-controller \
            -o jsonpath='{.items[*].metadata.namespace}' 2>/dev/null | awk '{print $1}' || true)"
        [ -n "$ns" ] && break
        sleep 5
    done
    if [ -z "$ns" ]; then
        log_error "Deployment shipwright-build-controller not found after 3 minutes; OpenShift Builds is incomplete"
        exit 1
    fi
    kubectl -n "$ns" rollout status deploy/shipwright-build-controller --timeout=5m
    kubectl -n "$ns" rollout status deploy/shipwright-build-webhook --timeout=5m
}

# Kind's registry is HTTP, so the strategy must turn TLS verification off for the
# hosts in registries-insecure, as the upstream strategy-managed-push sample does.
buildah_honors_insecure_registries() {
    kubectl get clusterbuildstrategy buildah -o json | jq -e '
        any(.spec.parameters[]?; .name == "registries-insecure")
        and ([.spec.steps[]? | .command[]?, .args[]?] | join("\n") | test("tlsVerify=false|--tls-verify=false"))
    ' >/dev/null
}

ensure_buildah_strategy() {
    # The CRDs must be served before the strategy can be applied. The webhook
    # restart in setup-webhook-cert.sh can still reject the first requests,
    # which the retry loop below absorbs.
    wait_for_shipwright_crds

    if kubectl get clusterbuildstrategy buildah &>/dev/null; then
        # OpenShift keeps the strategy from OpenShift Builds.
        if is_openshift || buildah_honors_insecure_registries; then
            log_info "ClusterBuildStrategy buildah already present"
            kubectl get clusterbuildstrategy buildah
            return
        fi
        # Deleted rather than applied over: steps merge by name, so an apply keeps its old steps.
        log_info "ClusterBuildStrategy buildah ignores registries-insecure; replacing it"
        kubectl delete clusterbuildstrategy buildah
    fi

    log_info "Applying ClusterBuildStrategy buildah (upstream ${SHIPWRIGHT_VERSION} sample)"
    local strategy attempt
    strategy="$(curl -fsSL "$STRATEGY_URL" \
        | sed 's/^  name: buildah-strategy-managed-push$/  name: buildah/')"
    for attempt in $(seq 1 30); do
        if printf '%s\n' "$strategy" | kubectl apply --filename -; then
            break
        fi
        log_info "ClusterBuildStrategy API not ready (attempt ${attempt}/30)"
        sleep 2
        if [ "$attempt" -eq 30 ]; then
            log_error "Failed to apply ClusterBuildStrategy buildah"
            exit 1
        fi
    done
    kubectl get clusterbuildstrategy buildah

    # Catches a SHIPWRIGHT_VERSION bump whose sample no longer handles registries-insecure.
    if ! is_openshift && ! buildah_honors_insecure_registries; then
        log_error "ClusterBuildStrategy buildah from ${STRATEGY_URL} ignores registries-insecure; Kind's HTTP registry push would fail"
        exit 1
    fi
}

main() {
    log_info "=== Shipwright Setup for E2E Tests (${SHIPWRIGHT_VERSION}) ==="
    check_prerequisites

    if is_openshift; then
        log_info "OpenShift cluster detected"
        ensure_openshift_builds
    else
        log_info "Non-OpenShift cluster (e.g. Kind); installing upstream Shipwright"
        check_kind_prerequisites
        install_upstream_shipwright
    fi

    ensure_buildah_strategy
    log_info "Shipwright is ready."
}

main "$@"
