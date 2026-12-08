#!/usr/bin/env bash
# Install a single binary by extracting it from a container image, instead of
# downloading a release asset from github.com.
#
# The Konflux build pods cannot reach github.com release downloads (the fetch
# returns a 504), which broke `make catalog-update` (opm). The tool is also
# published as a container image on quay.io, which the pods *can* reach, so we
# pull the image with skopeo and extract the binary from its layers.
#
# This is for images that cannot run a shell of their own: the opm image is
# distroless, so unlike operator-sdk it cannot copy itself into the shared
# workdir from a step in its own image.
#
# The Makefile's `opm` target skips its download when the binary already exists
# at $(LOCALBIN)/opm, so placing the binary there is enough to keep `make` off
# github.com.
#
# The caller pins a version, but the binary is located by name rather than by a
# fixed path: it lives at /bin today and has moved between releases, so a
# version bump cannot silently break the extraction.
#
# Usage:
#   install-tool-from-image.sh <image-ref> <binary-name> <dest>
#
# Requires: skopeo, tar, install (all present in the go-toolset build image once
# skopeo is dnf-installed).
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <image-ref> <binary-name> <dest>" >&2
  exit 2
fi

image="$1"
name="$2"
dest="$3"

authfile="${AUTHFILE:-${HOME}/.docker/config.json}"
auth_args=()
[[ -f "${authfile}" ]] && auth_args=(--authfile "${authfile}")

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

echo "Extracting ${name} from ${image}..."
# Copy only the host-platform image (a manifest list resolves to linux/amd64 on
# the build pod) into an OCI layout, then find the layer holding the binary.
skopeo copy ${auth_args[@]+"${auth_args[@]}"} "docker://${image}" "oci:${tmp}/layout:img"

for blob in "${tmp}"/layout/blobs/sha256/*; do
  # Match a file whose basename is <name> at any path; exclude directories
  # (their tar entries end with "/"). tar auto-detects gzip, so this handles
  # both compressed and uncompressed layers.
  member="$(tar -tf "${blob}" 2>/dev/null | grep -E "(^|/)${name}\$" | grep -v '/$' | head -n1 || true)"
  if [[ -n "${member}" ]]; then
    tar -xf "${blob}" -C "${tmp}" "${member}"
    install -D -m 0755 "${tmp}/${member}" "${dest}"
    echo "Installed ${dest} (${member}) from ${image}"
    exit 0
  fi
done

echo "ERROR: no file named ${name} found in any layer of ${image}" >&2
exit 1
