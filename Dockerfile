ARG BUILDPLATFORM
FROM --platform=$BUILDPLATFORM registry.access.redhat.com/ubi10/go-toolset:1.27.4-1796214065 AS builder
ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /workspace

COPY go.mod go.mod
COPY go.sum go.sum
COPY VERSION VERSION
COPY vendor/ vendor/
COPY cmd/main.go cmd/main.go
COPY cmd/build-api/main.go cmd/build-api/main.go
COPY cmd/workspace-agent/main.go cmd/workspace-agent/main.go
COPY cmd/task-scripts/main.go cmd/task-scripts/main.go
COPY api/ api/
COPY internal/ internal/

USER root
RUN chown -R 1001:0 /workspace && chmod -R 775 /workspace
USER 1001

ENV CGO_ENABLED=0
ENV GOCACHE=/workspace/.cache
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -trimpath -ldflags "-s -w" -o manager cmd/main.go
# Stamp the version, which caib compares with its own.
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -trimpath \
    -ldflags "-s -w -X github.com/centos-automotive-suite/automotive-dev-operator/internal/version.Version=$(cat VERSION)" \
    -o build-api cmd/build-api/main.go
# Static, so it runs in any workspace image, including ones without glibc.
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=vendor -trimpath -ldflags "-s -w" -o workspace-agent cmd/workspace-agent/main.go
# The step scripts Tasks run from this image, from the sources the operator embeds.
RUN go run -mod=vendor ./cmd/task-scripts --root task-scripts-root

FROM --platform=$TARGETPLATFORM registry.access.redhat.com/ubi10/ubi-minimal:latest

ARG VERSION=0.0.0
LABEL com.redhat.component="automotive-dev-operator-container" \
      name="automotive-dev-operator" \
      summary="Automotive Dev Operator" \
      description="OpenShift operator for automotive OS development" \
      io.k8s.display-name="Automotive Dev Operator" \
      io.k8s.description="Kubernetes operator for automotive OS development" \
      io.openshift.tags="automotive,operator" \
      vendor="Red Hat" \
      version="${VERSION}" \
      release="1"

COPY LICENSE /licenses/LICENSE

WORKDIR /
COPY --from=builder /workspace/manager .
COPY --from=builder /workspace/build-api .
COPY --from=builder /workspace/workspace-agent .
COPY --from=builder /workspace/task-scripts-root/ /
USER 65532:65532

ENTRYPOINT ["/manager"]
