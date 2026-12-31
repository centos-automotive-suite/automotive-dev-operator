# End-to-End Tests

This directory contains end-to-end tests for the Automotive Dev Operator.

## Prerequisites

- [Go](https://golang.org/dl/) (version 1.24+)
- [Kind](https://kind.sigs.k8s.io/) (Kubernetes in Docker) v0.31+, whose node image runs Kubernetes 1.35+: build pods mount the operator image as an [image volume](https://kubernetes.io/docs/concepts/storage/volumes/#image), on by default from 1.35
- [kubectl](https://kubernetes.io/docs/tasks/tools/)
- [Docker](https://www.docker.com/)
- [Tekton Pipelines](https://tekton.dev/) (will be installed automatically)

## Running E2E Tests Locally

### Local CRC/OpenShift (recommended)

Set up a local CRC cluster first, then use the local runner:

```bash
# One-time setup: provision CRC and expose the internal registry
hack/crc/setup-crc.sh

# Run a single lane or all tests
bash hack/run-e2e-local.sh operator
bash hack/run-e2e-local.sh auth
bash hack/run-e2e-local.sh bootc
bash hack/run-e2e-local.sh            # all lanes
```

See [hack/crc/README.md](../../hack/crc/README.md) for CRC setup details and prerequisites.

### Quick Start

```bash
# Run all e2e tests (this will create a Kind cluster, deploy the operator, and run tests)
make test-e2e
```

### Manual Setup

If you want more control over the test environment:

1. **Create a Kind cluster:**
   ```bash
   kind create cluster --name automotive-dev-e2e
   ```

2. **Install Tekton Pipelines:**
   ```bash
   kubectl apply --filename https://storage.googleapis.com/tekton-releases/pipeline/latest/release.yaml
   kubectl wait --for=condition=ready pod --all -n tekton-pipelines --timeout=5m
   ```

3. **Build and load the operator image:**
   ```bash
   make docker-build IMG=automotive-dev-operator:test
   kind load docker-image automotive-dev-operator:test --name automotive-dev-e2e
   ```

4. **Install CRDs and deploy the operator:**
   ```bash
   make install
   make deploy IMG=automotive-dev-operator:test
   ```

5. **Wait for the operator to be ready:**
   ```bash
   kubectl wait --for=condition=available --timeout=5m deployment/ado-operator -n automotive-dev-operator-system
   ```

6. **Run the tests:**
   ```bash
   go test ./test/e2e/ -v -ginkgo.v
   ```

7. **Cleanup:**
   ```bash
   kind delete cluster --name automotive-dev-e2e
   ```

## Test Lanes

Tests are split into independently-runnable lanes, each deployed into its own namespace:

| Lane | Label | Namespace | What it covers |
|------|-------|-----------|----------------|
| `smoke` | `smoke` | `e2e-smoke` | CRDs, OperatorConfig, Build API endpoints, CR lifecycle, guard rails, namespace cleanup |
| `operator` | `operator` | `e2e-operator` | Operator health, Tekton tasks/pipeline, Build API CRUD, ImageBuild lifecycle, error handling |
| `features` | `features` | `e2e-features` | TTL expiry, image propagation in Tekton Tasks, Build API log streaming |
| `auth` | `auth` | `e2e-auth` | OIDC authentication (OpenShift or Kind+Dex), including `caib login` reuse of a Jumpstarter token |
| `bootc` | `bootc` | `e2e-bootc` | Bootc container build via caib CLI |
| `internal-registry` | `internal-registry` | `e2e-internal-registry` | Internal-registry build path via `--internal-registry`, and a hybrid build that pushes the container with `--push` and the disk to the internal registry (OpenShift only; the hybrid spec also needs `REGISTRY_HOST`) |
| `package-mode` | `package-mode`, `smoke` | `e2e-package-mode` | Package mode disk image build (needs `REGISTRY_HOST`; runs on Kind) |
| `container-build` | `container-build` | `e2e-container-build` | Shipwright container builds via `caib container build` (OpenShift Builds, or Kind + `hack/e2e/setup-shipwright.sh`) |
| `manifest-validation` | `manifest-validation` | `e2e-manifest-validation` | AIB manifest schema/unknown-field validation behavior |
| `catalog` | `catalog` | `e2e-catalog` | Catalog discovery listing, sorting, latest filtering, and detail output |

On Kind, two lanes need an extra install before the tests. CI selects these prerequisites per lane or full-suite shard, and installs both for arbitrary label expressions:

- `auth` (and a full run): `hack/e2e/setup-dex.sh`
- `container-build` (and a full run): `hack/e2e/setup-shipwright.sh`. `make test-e2e` and `make test-e2e-container-build` run it first through `make e2e-setup-shipwright`.
  - On Kind it installs upstream Shipwright and a `buildah` ClusterBuildStrategy that honors `registries-insecure`, which the push to Kind's HTTP registry needs. It replaces an existing `buildah` strategy that ignores that parameter, and fails if the upstream sample it applies ignores it.
  - On OpenShift it ensures OpenShift Builds is installed, `shipwright-build-controller` is ready, and the `buildah` strategy exists.

Without Shipwright or the `buildah` ClusterBuildStrategy, the `container-build` specs fail before the operator is deployed; they do not skip.

### Running individual lanes

```bash
# Via Makefile
make test-e2e-smoke
make test-e2e-operator
make test-e2e-bootc
make test-e2e-container-build
make test-e2e-auth
make test-e2e-package-mode
make test-e2e-features
make test-e2e              # all lanes

# Via local runner (handles CRC/OpenShift setup)
bash hack/run-e2e-local.sh smoke
bash hack/run-e2e-local.sh operator
bash hack/run-e2e-local.sh bootc
bash hack/run-e2e-local.sh container-build
bash hack/run-e2e-local.sh auth
bash hack/run-e2e-local.sh package-mode
bash hack/run-e2e-local.sh features
bash hack/run-e2e-local.sh            # all lanes

# Via direct label filter (lanes without dedicated make/local shorthand)
go test ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="internal-registry"
go test ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="manifest-validation"
go test ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="catalog"
```

### Benchmarks

Times measured on CRC (cluster already running):

| Lane | macOS arm64 | Linux amd64 | `go test -timeout` |
|------|-------------|-------------|-------------------|
| `smoke` | ~3 min | ~3 min | 5m |
| `operator` | ~3 min | ~3 min | 5m |
| `auth` | ~3 min | ~3 min | 5m |
| `features` | ~4 min | ~4 min | 5m |
| `bootc` | ~7 min | ~7 min | 15m |
| `package-mode` | ~4 min | ~4 min | 15m |
| all | ~8 min | ~36 min | 60m |

## Spec Index

Run `make e2e-spec-index` (or `test/e2e/scripts/gen-spec-index.sh`) to print an auto-generated, lane-grouped index of every spec's group, test name, labels, and source location straight from `ginkgo --dry-run`. It needs no live cluster.

## Test Structure

- `e2e_suite_test.go`: Suite setup, `BeforeSuite`/`AfterSuite`
- `helpers_test.go`: Shared helpers — `sync.Once`-based operator deploy, Build API access, caib credentials, and utility functions (`applyImageBuildCR`, `createBuildViaCaib`, `waitForImageBuildPhase`, etc.)
- `service_ca_test.go`: On Kind, stands in for OpenShift's service CA, which issues the serving certificates of the upload and workspace agents (Services annotated `service.beta.openshift.io/serving-cert-secret-name`) and fills the CA bundle ConfigMaps annotated `service.beta.openshift.io/inject-cabundle`
- `operator_test.go`: Operator health checks (`Label("operator", "smoke")`)
- `smoke_test.go`: CRD availability, OperatorConfig, Build API endpoints, CR lifecycle, negative/guard-rail tests (`Label("smoke")`)
- `namespace_cleanup_test.go`: frees a namespace whose OperatorConfig and CatalogImage finalizers no controller will remove, and deletes the admission policies and metrics binding the operator created for it. It also checks that the running controllers reconcile the lane's OperatorConfig and a CatalogImage without adding a finalizer (`Label("smoke")`)
- `buildapi_test.go`: Build API CRUD via caib CLI and ownership enforcement (`Label("operator")`)
- `imagebuild_lifecycle_test.go`: Export/push phase and build cancellation (`Label("operator")`)
- `operatorconfig_e2e_test.go`: OperatorConfig osBuilds toggle (`Label("operator")`)
- `error_handling_test.go`: Concurrent builds isolation (`Label("operator")`)
- `bootc_build_test.go`: Bootc build, internal-registry build, and hybrid `--push` + `--internal-registry --disk` build via caib (`Label("bootc")`, `Label("internal-registry")`)
- `auth_test.go`: OIDC authentication and `caib login` reuse of a `jmp login` token (`Label("auth")`)
- `package_build_test.go`: Package mode disk image build (`Label("package-mode", "smoke")`)
- `features_e2e_test.go`: TTL expiry, image propagation, Build API log streaming (`Label("features")`)
- `manifest_validation_test.go`: caib manifest validation (`Label("manifest-validation")`)
- `container_build_test.go`: Shipwright container builds (`Label("container-build")`). On Kind the image must show up in the local registry (`127.0.0.1:$REGISTRY_PORT`, default `5001`) with a manifest digest equal to the ContainerBuild `status.imageDigest`, and the `--build-arg` image must carry the `version` label
- `catalog_discovery_test.go`: Catalog list/get output behavior (`Label("catalog")`)
- `../utils/`: Utility functions for running commands and managing processes

## GitHub Actions

The main E2E workflow runs on:

| Event | Execution |
|-------|-----------|
| Pull requests to `main` or `release-*` | One `selected` job running `smoke` |
| Merge queue for `main` | Two full-suite shards |
| Pushes to `main` or `release-*` | Two full-suite shards |
| Manual workflow dispatch, empty `label_filter` | Two full-suite shards |
| Manual workflow dispatch, supplied `label_filter` | One `selected` job running that expression |

Full-suite runs use two parallel ARM runners, each with its own Kind cluster, registry, and operator deployment:

| Shard | Ginkgo label filter | Namespace | Additional prerequisite |
|-------|---------------------|-----------|-------------------------|
| `builds` | `bootc \|\| internal-registry \|\| container-build` | `e2e-builds` | Shipwright |
| `core` | `!(bootc \|\| internal-registry \|\| container-build)` | `e2e-core` | Dex |

The complementary filters select each spec once. Package-mode runs in Core to balance the work. Specs execute sequentially within each shard, preserving their ordered groups. A failing shard lets its sibling finish.

The required `e2e-tests` check aggregates the selected jobs and passes only when all succeed. Failed, cancelled, or unexpectedly skipped execution cannot produce a successful aggregate check.

For recognized single lanes, filtered dispatches use the lane namespaces listed above and timeouts from `hack/e2e/timeouts.env` (falling back to the full-suite timeout if a lane has no entry). Other expressions use `e2e-filtered`, the full-suite timeout, and both Dex and Shipwright. Full-suite shards also use the full-suite timeout; each runner job has a 90-minute limit. Filters selecting no specs fail.

Individual lanes can be triggered on PRs via comment commands:
- `/e2e-smoke`, `/e2e-operator`, `/e2e-bootc`, `/e2e-auth`, `/e2e-package-mode`, `/e2e-features`, `/e2e-test-all`
- `/e2e-container-build`

Comment-triggered runs use one runner per command, including `/e2e-test-all`, and publish an `e2e / <lane>` commit status.

See `.github/workflows/e2e.yml` and `.github/workflows/e2e-lanes.yml` for the CI configuration.

### Comparing serial and parallel execution

On the same commit, dispatch with an empty `label_filter` for the parallel full suite, or `bootc || !bootc` for the full suite on one runner. Compare elapsed time, queueing, total runner-minutes, and executed spec identities across repeated runs. Parallel jobs repeat setup and image downloads, so elapsed-time savings and runner usage need to be measured together.

## Debugging Test Failures

For the main workflow, download `e2e-results-<shard>-<attempt>` for the Ginkgo JSON report and `e2e-logs-<shard>-<attempt>` for failure diagnostics. `<shard>` is `builds`, `core`, or `selected`; `<attempt>` is the workflow run attempt. A report may be absent if compilation or setup failed before the suite ran. Comment-triggered runs upload failure diagnostics as `e2e-logs`.

If tests fail, check:

1. **Controller logs** (the operator runs the OperatorConfig controller; the build controller runs the rest):
   ```bash
   kubectl logs -n automotive-dev-operator-system -l control-plane=operator
   kubectl logs -n automotive-dev-operator-system -l control-plane=build-controller
   ```

2. **Pod status:**
   ```bash
   kubectl get pods -n automotive-dev-operator-system -o wide
   ```

3. **Events:**
   ```bash
   kubectl get events -n automotive-dev-operator-system --sort-by='.lastTimestamp'
   ```

4. **Custom resources:**
   ```bash
   kubectl get operatorconfig -n automotive-dev-operator-system -o yaml
   kubectl get imagebuilds -n automotive-dev-operator-system -o yaml
   ```

## Stuck namespaces

Earlier operator versions put a finalizer on `OperatorConfig` and `CatalogImage`. Only the controllers in that namespace removed it, and deleting a namespace removes its pods first, so an `e2e-test-*` namespace could stay `Terminating` forever. The operator no longer adds these finalizers.

`CleanupNamespace` in `test/utils/utils.go` deletes the namespace without waiting, then strips finalizers every 5s until it is gone, so an interrupted `AfterSuite` still frees a namespace an earlier version left stuck.

Once the namespace is gone, `CleanupNamespace` also deletes the cluster-scoped objects the operator created for it: `ado-build-pod-patch-<ns>`, `ado-workload-accounts-<ns>` (policies and bindings) and `ado-metrics-reader-<ns>`. Deleting the namespace removes the operator's pod before the operator can delete them. If an interrupted `AfterSuite` runs out of time first, the next run of the same lane deletes them before it deploys.

To clear a stuck namespace by hand:

```bash
NS=e2e-test-all
for obj in $(kubectl get operatorconfigs.automotive.sdv.cloud.redhat.com,catalogimages.automotive.sdv.cloud.redhat.com -n "$NS" -o name); do
  kubectl patch "$obj" -n "$NS" --type=merge -p '{"metadata":{"finalizers":[]}}'
done
kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy \
  "ado-build-pod-patch-$NS" "ado-workload-accounts-$NS" --ignore-not-found
kubectl delete clusterrolebinding "ado-metrics-reader-$NS" --ignore-not-found
```

Stripping the finalizers skips the operator's cleanup, so the last two commands delete the cluster-scoped objects the operator created for that namespace.

## Writing New Tests

When adding new test cases:

1. Follow the existing test structure using Ginkgo/Gomega
2. Use descriptive test names with `It("should ...")` 
3. Add proper cleanup in `AfterEach` or `AfterAll` blocks
4. Use `Eventually` for asynchronous checks
5. Check both positive and negative scenarios

