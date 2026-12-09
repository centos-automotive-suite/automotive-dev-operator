# VERSION defines the project version for the bundle.
# The default is read from the VERSION file at the project root.
# To override for a single command: make bundle VERSION=0.0.2
# To override via environment: export VERSION=0.0.2
# MAKEFILE_DIR is read now: once Makefile.e2e includes hack/e2e/timeouts.env,
# MAKEFILE_LIST's last word is no longer this file.
MAKEFILE_DIR := $(dir $(lastword $(MAKEFILE_LIST)))
VERSION ?= $(shell cat $(MAKEFILE_DIR)VERSION 2>/dev/null || echo 0.0.0)

# Stamps VERSION into caib and the Build API, which compare their versions.
VERSION_LDFLAGS = -X github.com/centos-automotive-suite/automotive-dev-operator/internal/version.Version=$(VERSION)

# CHANNELS define the bundle channels used in the bundle.
# Add a new line here if you would like to change its default config. (E.g CHANNELS = "candidate,fast,stable")
# To re-generate a bundle for other specific channels without changing the standard setup, you can:
# - use the CHANNELS as arg of the bundle target (e.g make bundle CHANNELS=candidate,fast,stable)
# - use environment variables to overwrite this value (e.g export CHANNELS="candidate,fast,stable")
ifneq ($(origin CHANNELS), undefined)
BUNDLE_CHANNELS := --channels=$(CHANNELS)
endif

# DEFAULT_CHANNEL defines the default channel used in the bundle.
# Add a new line here if you would like to change its default config. (E.g DEFAULT_CHANNEL = "stable")
# To re-generate a bundle for any other default channel without changing the default setup, you can:
# - use the DEFAULT_CHANNEL as arg of the bundle target (e.g make bundle DEFAULT_CHANNEL=stable)
# - use environment variables to overwrite this value (e.g export DEFAULT_CHANNEL="stable")
ifneq ($(origin DEFAULT_CHANNEL), undefined)
BUNDLE_DEFAULT_CHANNEL := --default-channel=$(DEFAULT_CHANNEL)
endif
BUNDLE_METADATA_OPTS ?= $(BUNDLE_CHANNELS) $(BUNDLE_DEFAULT_CHANNEL)

# IMAGE_TAG_BASE defines the docker.io namespace and part of the image name for remote images.
# This variable is used to construct full image tags for bundle and catalog images.
#
# For example, running 'make bundle-build bundle-push catalog-build catalog-push' will build and push both
# sdv.cloud.redhat.com/automotive-dev-operator-bundle:$VERSION and sdv.cloud.redhat.com/automotive-dev-operator-catalog:$VERSION.
IMAGE_TAG_BASE ?= quay.io/rh-sdv-cloud/automotive-dev-operator

# BUNDLE_IMG defines the image:tag used for the bundle.
# You can use it as an arg. (E.g make bundle-build BUNDLE_IMG=<some-registry>/<project-name-bundle>:<tag>)
BUNDLE_IMG ?= $(IMAGE_TAG_BASE)-bundle:v$(VERSION)

# BUNDLE_GEN_FLAGS are the flags passed to the operator-sdk generate bundle command
BUNDLE_GEN_FLAGS ?= -q --overwrite --version $(VERSION) $(BUNDLE_METADATA_OPTS)

# USE_IMAGE_DIGESTS defines if images are resolved via tags or digests
# You can enable this value if you would like to use SHA Based Digests
# To enable set flag to true
USE_IMAGE_DIGESTS ?= false
ifeq ($(USE_IMAGE_DIGESTS), true)
	BUNDLE_GEN_FLAGS += --use-image-digests
endif

# Set the Operator SDK version to use for local builds. By default, what is installed on the system is used.
# This is useful for CI or a project to utilize a specific version of the operator-sdk toolkit.
# CI does not use this: the Konflux bundle pipelines take operator-sdk from
# quay.io/operator-framework/operator-sdk, which MintMaker keeps up to date.
OPERATOR_SDK_VERSION ?= v1.42.0
# Image URL to use all building/pushing image targets
IMG ?= $(IMAGE_TAG_BASE):v$(VERSION)
# ENVTEST_K8S_VERSION refers to the version of kubebuilder assets to be downloaded by envtest binary.
ENVTEST_K8S_VERSION = 1.34.0

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= podman

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

# BUILD_PLATFORM defines the target platform for building images
BUILD_PLATFORM ?= linux/arm64

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

# Each Deployment gets a role generated from the RBAC markers of the code it
# runs: the operator (manager-role) runs only the operatorconfig controller,
# the build controller (--mode=build) every other controller package, and the
# build API internal/buildapi.
BUILD_CONTROLLER_PATHS = $(foreach d,$(filter-out internal/controller/operatorconfig/ internal/controller/test/,$(wildcard internal/controller/*/)),paths="./$(d)...")

# Deployments in config/manager whose OPERATOR_IMAGE `make deploy` points at IMG.
MANAGER_DEPLOYMENTS = manager.yaml build_controller.yaml

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./api/..." paths="./internal/controller/operatorconfig/..." output:crd:artifacts:config=config/crd/bases
	$(CONTROLLER_GEN) rbac:roleName=build-controller-role $(BUILD_CONTROLLER_PATHS) output:rbac:artifacts:config=config/rbac/build-controller
	$(CONTROLLER_GEN) rbac:roleName=build-api-role paths="./internal/buildapi/..." output:rbac:artifacts:config=config/rbac/build-api

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./api/..." paths="./internal/controller/..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: generate-openapi
generate-openapi: ## Copy the canonical Build API specification to the documentation.
	cp internal/buildapi/openapi.yaml docs/openapi.yaml

.PHONY: verify-openapi
verify-openapi: ## Check that the published OpenAPI matches the embedded specification.
	@cmp internal/buildapi/openapi.yaml docs/openapi.yaml || { echo "OpenAPI drift: run make generate-openapi"; exit 1; }

.PHONY: vet
vet: ## Run go vet against code.
	go vet -tags containers_image_openpgp ./...

.PHONY: test
test: verify-openapi manifests generate fmt vet envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test -tags containers_image_openpgp $$(go list ./... | grep -v /e2e) -coverprofile cover.out

include Makefile.e2e

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GOLANGCI_LINT) run --fix

.PHONY: lint-shell
lint-shell: ## Run shellcheck on shell scripts
	find . -name '*.sh' -not -path './.git/*' -not -path './vendor/*' -print0 | xargs -0 shellcheck --severity=warning

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) buildx build -f Dockerfile --build-arg VERSION=$(VERSION) --platform $(BUILD_PLATFORM) --load -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/amd64,linux/arm64
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name automotive-dev-operator-builder
	$(CONTAINER_TOOL) buildx use automotive-dev-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --build-arg VERSION=$(VERSION) --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm automotive-dev-operator-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG}
	$(KUSTOMIZE) build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = true
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

NAMESPACE ?= automotive-dev-operator-system

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	@cd $(CURDIR)/config/default && $(KUSTOMIZE) edit set namespace $(NAMESPACE); \
	cd $(CURDIR)/config/manager && for f in $(MANAGER_DEPLOYMENTS); do cp $$f $$f.orig; done; \
	trap 'cd $(CURDIR)/config/default && $(KUSTOMIZE) edit set namespace automotive-dev-operator-system; cd $(CURDIR)/config/manager && for f in $(MANAGER_DEPLOYMENTS); do mv -f $$f.orig $$f 2>/dev/null || true; done' EXIT; \
	cd $(CURDIR)/config/manager && $(KUSTOMIZE) edit set image controller=${IMG}; \
	cd $(CURDIR)/config/manager && sed -i.bak 's|value: quay.io/rh-sdv-cloud/automotive-dev-operator:latest|value: ${IMG}|g' $(MANAGER_DEPLOYMENTS) && rm -f *.yaml.bak; \
	cd $(CURDIR) && $(KUSTOMIZE) build config/default | $(KUBECTL) apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@cd $(CURDIR)/config/default && $(KUSTOMIZE) edit set namespace $(NAMESPACE); \
	trap 'cd $(CURDIR)/config/default && $(KUSTOMIZE) edit set namespace automotive-dev-operator-system' EXIT; \
	cd $(CURDIR) && $(KUSTOMIZE) build config/default | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint

## Tool Versions
KUSTOMIZE_VERSION ?= v5.4.3
CONTROLLER_TOOLS_VERSION ?= v0.19.0
ENVTEST_VERSION ?= release-0.19
GOLANGCI_LINT_VERSION ?= v2.15.0

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f $(1) || true ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv $(1) $(1)-$(3) ;\
} ;\
ln -sf $(1)-$(3) $(1)
endef

.PHONY: operator-sdk
OPERATOR_SDK ?= $(LOCALBIN)/operator-sdk
operator-sdk: ## Download operator-sdk locally if necessary.
ifeq (,$(wildcard $(OPERATOR_SDK)))
ifeq (, $(shell which operator-sdk 2>/dev/null))
	@{ \
	set -e ;\
	mkdir -p $(dir $(OPERATOR_SDK)) ;\
	OS=$(shell go env GOOS) && ARCH=$(shell go env GOARCH) && \
	curl -fsSLo $(OPERATOR_SDK).tmp https://github.com/operator-framework/operator-sdk/releases/download/$(OPERATOR_SDK_VERSION)/operator-sdk_$${OS}_$${ARCH} || { rm -f $(OPERATOR_SDK).tmp; exit 1; } ;\
	chmod +x $(OPERATOR_SDK).tmp ;\
	mv $(OPERATOR_SDK).tmp $(OPERATOR_SDK) ;\
	}
else
OPERATOR_SDK = $(shell which operator-sdk)
endif
endif

.PHONY: bundle
bundle: manifests kustomize operator-sdk ## Generate bundle manifests and metadata, then validate generated files.
	$(OPERATOR_SDK) generate kustomize manifests -q
	cd config/manager && $(KUSTOMIZE) edit set image controller=$(IMG)
	$(KUSTOMIZE) build config/manifests | $(OPERATOR_SDK) generate bundle $(BUNDLE_GEN_FLAGS)
	@# Replace OPERATOR_IMAGE environment variable and VERSION placeholder in CSV
	sed -i.bak 's|value: controller:latest|value: $(IMG)|g' ./bundle/manifests/*.yaml && rm -f ./bundle/manifests/*.bak
	sed -i.bak 's|value: $(IMAGE_TAG_BASE):latest|value: $(IMG)|g' ./bundle/manifests/*.yaml && rm -f ./bundle/manifests/*.bak
	sed -i.bak 's|VERSION|$(VERSION)|g' ./bundle/manifests/*.yaml && rm -f ./bundle/manifests/*.bak
	$(OPERATOR_SDK) bundle validate ./bundle

.PHONY: bundle-build
bundle-build: ## Build the bundle image.
	$(CONTAINER_TOOL) build -f bundle.Dockerfile -t $(BUNDLE_IMG) .

.PHONY: bundle-push
bundle-push: ## Push the bundle image.
	$(MAKE) docker-push IMG=$(BUNDLE_IMG)

.PHONY: opm
OPM = $(LOCALBIN)/opm
opm: ## Download opm locally if necessary.
# The version below is for local builds. CI extracts opm from
# quay.io/operator-framework/opm (see .tekton/catalog-*.yaml), which Renovate
# tracks via a custom manager in renovate.json.
ifeq (,$(wildcard $(OPM)))
ifeq (,$(shell which opm 2>/dev/null))
	@{ \
	set -e ;\
	mkdir -p $(dir $(OPM)) ;\
	OS=$(shell go env GOOS) && ARCH=$(shell go env GOARCH) && \
	curl -fsSLo $(OPM).tmp https://github.com/operator-framework/operator-registry/releases/download/v1.60.0/$${OS}-$${ARCH}-opm || { rm -f $(OPM).tmp; exit 1; } ;\
	chmod +x $(OPM).tmp ;\
	mv $(OPM).tmp $(OPM) ;\
	}
else
OPM = $(shell which opm)
endif
endif

# A comma-separated list of bundle images (e.g. make catalog-build BUNDLE_IMGS=example.com/operator-bundle:v0.1.0,example.com/operator-bundle:v0.2.0).
# These images MUST exist in a registry and be pull-able.
BUNDLE_IMGS ?= $(BUNDLE_IMG)

# The image tag given to the resulting catalog image (e.g. make catalog-build CATALOG_IMG=example.com/operator-catalog:v0.2.0).
CATALOG_IMG ?= $(IMAGE_TAG_BASE)-catalog:v$(VERSION)

# Set CATALOG_BASE_IMG to an existing catalog image tag to add $BUNDLE_IMGS to that image.
ifneq ($(origin CATALOG_BASE_IMG), undefined)
FROM_INDEX_OPT := --from-index $(CATALOG_BASE_IMG)
endif

# Build a catalog image using File-Based Catalog (FBC)
.PHONY: catalog-build
catalog-build: opm catalog-update ## Build a catalog image.
	$(CONTAINER_TOOL) build -f catalog.Dockerfile -t $(CATALOG_IMG) .

# Push the catalog image.
.PHONY: catalog-push
catalog-push: ## Push a catalog image.
	$(MAKE) docker-push IMG=$(CATALOG_IMG)

# Deploy catalog to OpenShift OperatorHub
.PHONY: catalog-deploy
catalog-deploy: ## Build and deploy the catalog to OpenShift OperatorHub
	@echo "Building and deploying operator catalog..."
	./deploy-catalog.sh

.PHONY: catalog-update
# Fallback: when bundle image isn't pushed yet, render from local bundle/ dir.
# opm emits image: "" for local dirs (no registry ref), so sed injects BUNDLE_IMG.
# The leading YAML '---' separator from opm output is stripped to avoid duplicating
# the one already emitted by the echo block.
catalog-update: opm ## Generate catalog configuration for current version
	@echo "Generating catalog configuration for version $(VERSION)..."
	@mkdir -p catalog
	@{ \
		echo "---"; \
		echo "defaultChannel: $(or $(DEFAULT_CHANNEL),alpha)"; \
		echo "name: automotive-dev-operator"; \
		echo "schema: olm.package"; \
		echo "---"; \
		echo "schema: olm.channel"; \
		echo "package: automotive-dev-operator"; \
		echo "name: $(or $(DEFAULT_CHANNEL),alpha)"; \
		echo "entries:"; \
		echo "  - name: automotive-dev-operator.v$(VERSION)"; \
		echo "---"; \
		rendered=$$( \
			if $(OPM) render $(BUNDLE_IMG) -o yaml 2>/dev/null; then true; \
			else \
				echo "Note: Bundle image not available remotely, rendering from local bundle/ directory" >&2; \
				$(OPM) render bundle/ -o yaml | \
					sed 's|^image: ""|image: $(BUNDLE_IMG)|'; \
			fi \
		) && echo "$$rendered" | sed '1{/^---$$/d}'; \
	} > catalog/automotive-dev-operator.yaml
	@# Add openshift-pipelines dependency (opm render doesn't include it)
	@awk '\
		/^- type: olm\.package$$/ { in_pkg=1 } \
		in_pkg && /version:/ { \
			print; \
			print "- type: olm.package.required"; \
			print "  value:"; \
			print "    packageName: openshift-pipelines-operator-rh"; \
			print "    versionRange: \">=1.12.0\""; \
			in_pkg=0; next \
		} \
		{ print }' catalog/automotive-dev-operator.yaml > catalog/automotive-dev-operator.yaml.tmp
	@mv catalog/automotive-dev-operator.yaml.tmp catalog/automotive-dev-operator.yaml
	@echo "Catalog generated for version $(VERSION) with bundle image: $(BUNDLE_IMG)"

.PHONY: build-caib
build-caib: ## Build the caib tool
	go build -tags containers_image_openpgp -ldflags "$(VERSION_LDFLAGS)" -o bin/caib ./cmd/caib

.PHONY: build-api-server
build-api-server: ## Build the api server
	go build -ldflags "$(VERSION_LDFLAGS)" -o bin/build-api cmd/build-api/main.go

# Tekton Bundle configuration
TEKTON_TASKS_DIR ?= _output/tasks
TEKTON_BUNDLE_IMG ?= $(IMAGE_TAG_BASE)-tekton-tasks:$(VERSION)
# The operator image of the same commit, pinned by digest: the bundle's build
# task runs its step scripts from it, so it must be pushed first.
TASK_SCRIPTS_IMG ?=

.PHONY: export-tasks
export-tasks: ## Export Tekton task definitions as YAML (needs TASK_SCRIPTS_IMG=<operator image>@sha256:...)
	go run ./cmd/export-tasks --output-dir $(TEKTON_TASKS_DIR) --scripts-image "$(TASK_SCRIPTS_IMG)"

.PHONY: bundle-tasks
bundle-tasks: export-tasks ## Build and push a Tekton Bundle OCI image from exported tasks
	tkn bundle push $(TEKTON_BUNDLE_IMG) $(addprefix -f ,$(wildcard $(TEKTON_TASKS_DIR)/*.yaml))

COSIGN_PUB_KEY ?= hack/cosign.pub

.PHONY: verify-bundle
verify-bundle: ## Verify cosign signature on the Tekton Bundle image
	cosign verify --key $(COSIGN_PUB_KEY) $(TEKTON_BUNDLE_IMG)

##@ Release

.PHONY: prepare-release
prepare-release: ## Prepare a release (usage: make prepare-release VERSION=0.1.0)
	@./hack/prepare-release.sh $(VERSION)

.PHONY: bundle-validate-operatorhub
bundle-validate-operatorhub: operator-sdk ## Validate bundle for OperatorHub submission
	$(OPERATOR_SDK) bundle validate ./bundle
	$(OPERATOR_SDK) bundle validate ./bundle --select-optional name=operatorhubv2
	$(OPERATOR_SDK) bundle validate ./bundle --select-optional name=capabilities
	$(OPERATOR_SDK) bundle validate ./bundle --select-optional name=categories

.PHONY: community-operators-bundle
community-operators-bundle: bundle ## Prepare bundle for community-operators-prod submission
	@mkdir -p community-operators-prod/operators/automotive-dev-operator/$(VERSION)/manifests
	@mkdir -p community-operators-prod/operators/automotive-dev-operator/$(VERSION)/metadata
	@cp -r bundle/manifests/* community-operators-prod/operators/automotive-dev-operator/$(VERSION)/manifests/
	@cp -r bundle/metadata/* community-operators-prod/operators/automotive-dev-operator/$(VERSION)/metadata/
	@sed -i '/^[[:space:]]*com\.redhat\.openshift\.versions:/d' community-operators-prod/operators/automotive-dev-operator/$(VERSION)/metadata/annotations.yaml
	@echo '  com.redhat.openshift.versions: v4.21' >> community-operators-prod/operators/automotive-dev-operator/$(VERSION)/metadata/annotations.yaml
	@if [ ! -f community-operators-prod/operators/automotive-dev-operator/ci.yaml ]; then \
		echo "updateGraph: semver-mode" > community-operators-prod/operators/automotive-dev-operator/ci.yaml; \
		echo "Created ci.yaml with default updateGraph: semver-mode"; \
	else \
		echo "Using existing ci.yaml (not overwriting)"; \
	fi
	@echo "Bundle prepared at: community-operators-prod/operators/automotive-dev-operator/$(VERSION)"

# go-toolset is pinned by Go version and build (1.27.4-<release>); the build is
# looked up first, so a Go version with no image fails before any file changes.
.PHONY: bump-go
bump-go: ## Update Go version everywhere (usage: make bump-go GO_PATCH_VERSION=1.26.3)
	@if [ -z "$(GO_PATCH_VERSION)" ]; then \
		echo "Usage: make bump-go GO_PATCH_VERSION=1.26.3"; exit 1; \
	fi
	@if ! echo "$(GO_PATCH_VERSION)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$'; then \
		echo "Error: GO_PATCH_VERSION must be in X.Y.Z format (got '$(GO_PATCH_VERSION)')"; exit 1; \
	fi
	$(eval GO_MINOR_VERSION := $(shell echo $(GO_PATCH_VERSION) | cut -d. -f1,2))
	@echo "Bumping Go: minor=$(GO_MINOR_VERSION) patch=$(GO_PATCH_VERSION)"
	@release=$$(skopeo inspect --no-tags docker://registry.access.redhat.com/ubi10/go-toolset:$(GO_PATCH_VERSION) | jq -er .Labels.release) || { \
		echo "Error: no ubi10/go-toolset image ships Go $(GO_PATCH_VERSION)"; exit 1; \
	}; \
	echo "go-toolset: $(GO_PATCH_VERSION)-$$release"; \
	perl -pi -e "s/go-toolset:[0-9][0-9.]*-[0-9]+/go-toolset:$(GO_PATCH_VERSION)-$$release/" \
		.tekton/bundle-pull-request.yaml \
		.tekton/bundle-push.yaml \
		.tekton/catalog-pull-request.yaml \
		.tekton/catalog-push.yaml \
		Dockerfile
	@perl -pi -e "s/(GO_VERSION: ['\"]?)[0-9]+\.[0-9]+(['\"]?)/\$${1}$(GO_MINOR_VERSION)\$${2}/" \
		.github/workflows/build.yml \
		.github/workflows/e2e-lanes.yml \
		.github/workflows/e2e.yml \
		.github/workflows/lint.yml \
		.github/workflows/test-images.yml
	@perl -pi -e 's/^go [0-9]+\.[0-9]+\.[0-9]+/go $(GO_PATCH_VERSION)/' go.mod
	@echo "Running go mod tidy, go mod vendor and make generate manifests..."
	go mod tidy
	go mod vendor
	$(MAKE) generate manifests

.PHONY: release-images
release-images: docker-buildx bundle-build bundle-push catalog-build catalog-push ## Build and push all release images (operator, bundle, catalog)
