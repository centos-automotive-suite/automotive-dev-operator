# shellcheck shell=bash
# NOTE: common.sh is prepended to this script at embed time.

set -o pipefail

# WORKSPACE_PATH and MANIFEST_CONFIG_PATH are the Task's workspaces, from the step's env.
BUILD_START_TIME=$(date +%s)

: "${BUILD_MODE:=bootc}"
: "${COMPRESSION:=gzip}"
: "${ARTIFACT_NAME:=}"
: "${BUILD_DISK_IMAGE:=false}"
: "${REBUILD_BUILDER:=false}"
: "${USE_PERSISTENT_CACHE:=false}"
: "${REPRODUCIBLE:=false}"
: "${SECURE_BUILD:=false}"
: "${INSECURE_REGISTRY:=false}"
: "${BUILDER_IMAGE:=}"
: "${CLUSTER_REGISTRY_ROUTE:=}"
: "${CONTAINER_PUSH:=}"
: "${CONTAINER_REF:=}"
: "${RESTORE_SOURCES_REF:=}"
: "${SEED_REF:=}" "${SEED_PUBLISH_REF:=}" "${SEED_PATH:=}" "${SEED_REPOSITORIES:=}"
: "${EXPORT_FORMAT:=}"
: "${HERMETO_PREFETCH:=false}"
: "${RESOLVE_ONLY:=false}"
: "${HERMETO_IMAGE:=}"

BUILD_DIR=""
LOCAL_BUILDER_IMAGE=""
CONTAINER_PUSH_PID=""
CONTAINER_PUSH_DIGEST_FILE="/tmp/container-push-digest.txt"
CONTAINER_IMAGE_DIGEST=""
AIB_METADATA_PID=""
AIB_METADATA_FINISHED=false
RESTORE_TMPDIR=""
CONTAINER_OCI_DIR=""
AIB_COMMAND=""
AIB_VERSION=""
AIB_IMAGE_PINNED=""
FINAL_NAME=""
AIB_BUILD_NETWORK_DISABLED=false
AIB_SOURCE_PREFETCH_REQUIRED=false
BUILDER_AUTH_FILE=""
WORKSPACE_PEAK_FILE="/tmp/workspace-peak-bytes"
WORKSPACE_SAMPLER_PID=""
NETWORK_RX_START=""
CONTAINER_IMAGE_BYTES=""
SEED_RESULT="" SEED_MESSAGE="" SEED_BUILD_ROOT="" SEED_OUTCOME=null SEED_PUBLICATION=null

cleanup() {
  local status=$?

  if [ "$status" -ne 0 ] && [ -n "$CONTAINER_PUSH_PID" ] && kill -0 "$CONTAINER_PUSH_PID" 2>/dev/null; then
    kill "$CONTAINER_PUSH_PID" 2>/dev/null || true
    wait "$CONTAINER_PUSH_PID" 2>/dev/null || true
  fi
  if [ -n "$AIB_METADATA_PID" ] && kill -0 "$AIB_METADATA_PID" 2>/dev/null; then
    kill "$AIB_METADATA_PID" 2>/dev/null || true
    wait "$AIB_METADATA_PID" 2>/dev/null || true
  fi
  stop_workspace_sampler
  [ -z "$RESTORE_TMPDIR" ] || rm -rf "$RESTORE_TMPDIR"
  [ -z "$CONTAINER_OCI_DIR" ] || rm -rf "$CONTAINER_OCI_DIR"
  [ -z "${BUILDER_AUTH_FILE:-}" ] || rm -f "$BUILDER_AUTH_FILE"

  return "$status"
}
trap cleanup EXIT

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

validate_boolean() {
  local name="$1" value="$2"
  case "$value" in
    true|false) ;;
    *) fail "$name must be true or false, got '$value'" ;;
  esac
}

# Build cost measurements. A value that cannot be measured is reported as
# null, never zero, so a gate can tell "not measured" from "nothing used".
filesystem_used_bytes() {
  df -B1 --output=used "$1" 2>/dev/null | awk 'NR == 2 && $1 ~ /^[0-9]+$/ { print $1 }'
}

# /sys is the host's (hostPath mount), but /proc/net follows this pod's network
# namespace. Only the default-route interface carries downloads; loopback and
# bridges for nested containers would count the same bytes again.
network_rx_bytes() {
  local proc_net="$1" iface
  iface=$(awk '$2 == "00000000" { print $1; exit }' "$proc_net/route" 2>/dev/null)
  [ -n "$iface" ] || iface=$(awk '$1 ~ /^0+$/ && $2 == "00" && $10 != "lo" { print $10; exit }' "$proc_net/ipv6_route" 2>/dev/null)
  [ -n "$iface" ] || return 0
  sed 's/:/ /' "$proc_net/dev" | awk -v iface="$iface" '$1 == iface { print $2; exit }'
}

# Scratch space is released before the build ends, so sample the workspace
# volume for its peak rather than reading usage once at the end.
start_workspace_sampler() {
  local used
  used=$(filesystem_used_bytes "$WORKSPACE_PATH")
  [ -n "$used" ] || return 0
  printf '%s' "$used" > "$WORKSPACE_PEAK_FILE"
  (
    local peak="$used"
    while sleep 5; do
      used=$(filesystem_used_bytes "$WORKSPACE_PATH")
      if [ -n "$used" ] && [ "$used" -gt "$peak" ]; then
        peak="$used"
        printf '%s' "$peak" > "$WORKSPACE_PEAK_FILE.tmp" && mv "$WORKSPACE_PEAK_FILE.tmp" "$WORKSPACE_PEAK_FILE"
      fi
    done
  ) >/dev/null 2>&1 &
  WORKSPACE_SAMPLER_PID=$!
}

stop_workspace_sampler() {
  if [ -n "$WORKSPACE_SAMPLER_PID" ]; then
    kill "$WORKSPACE_SAMPLER_PID" 2>/dev/null || true
    wait "$WORKSPACE_SAMPLER_PID" 2>/dev/null || true
    WORKSPACE_SAMPLER_PID=""
  fi
}

workspace_peak_bytes() {
  local peak used
  peak=$(cat "$WORKSPACE_PEAK_FILE" 2>/dev/null)
  [[ "$peak" =~ ^[0-9]+$ ]] || return 0
  used=$(filesystem_used_bytes "$WORKSPACE_PATH")
  if [ -n "$used" ] && [ "$used" -gt "$peak" ]; then
    peak="$used"
  fi
  printf '%s' "$peak"
}

# Compressed size of what artifact-filename names: the disk when one was
# built, otherwise the pushed container. FINAL_NAME is set by finalize_artifact:
#   <name>.raw.gz etc.   a compressed disk file in $WORKSPACE_PATH
#   <name>.tar.gz        whose parts may instead be in "$WORKSPACE_PATH/<name>.tar.gz-parts"
#   container:<ref>      only a container was pushed
# Part .size files record uncompressed sizes and are not counted. Always
# returns 0 so a failed measurement is reported as null, not a build failure.
artifact_bytes() {
  local size="" total=0 part
  case "$FINAL_NAME" in
    "") return 0 ;;
    container:*) size="${CONTAINER_IMAGE_BYTES:-}" ;;
    *)
      if [ -d "$WORKSPACE_PATH/${FINAL_NAME}-parts" ]; then
        for part in "$WORKSPACE_PATH/${FINAL_NAME}-parts"/*; do
          [[ "$part" == *.size ]] && continue
          size=$($GET_SIZE_CMD "$part" 2>/dev/null) || return 0
          [[ "$size" =~ ^[0-9]+$ ]] || return 0
          total=$((total + size))
        done
        size=$total
      else
        size=$($GET_SIZE_CMD "$WORKSPACE_PATH/$FINAL_NAME" 2>/dev/null) || return 0
      fi ;;
  esac
  if [[ "$size" =~ ^[0-9]+$ ]]; then printf '%s' "$size"; fi
  return 0
}

# What a pull downloads besides the manifest: the config and layers it lists.
oci_image_bytes() {
  python3 -c 'import json,sys,pathlib; d=pathlib.Path(sys.argv[1]); e=json.loads((d/"index.json").read_text())["manifests"][0]; m=json.loads((d/"blobs"/e["digest"].replace(":","/")).read_text()); print(m["config"]["size"]+sum(l["size"] for l in m["layers"]))' "$1" 2>/dev/null || true
}

json_number_or_null() {
  if [[ "$1" =~ ^[0-9]+$ ]]; then printf '%s' "$1"; else printf 'null'; fi
}

# $8 is the seed outcome as JSON, $9 the seed publication as JSON.
build_timing_json() {
  printf '{"setup_s":%d,"build_s":%d,"post_build_s":%d,"total_s":%d,"artifact_bytes":%s,"downloaded_bytes":%s,"peak_workspace_bytes":%s,"seed":%s,"seed_publication":%s}' \
    "$1" "$2" "$3" "$4" "$(json_number_or_null "$5")" "$(json_number_or_null "$6")" "$(json_number_or_null "$7")" "${8:-null}" "${9:-null}"
}

validate_config() {
  [ -n "$DISTRO" ] || fail "distro is required"
  [ -n "$TARGET" ] || fail "target is required"
  [ -n "$TARGET_ARCH" ] || fail "target architecture is required"
  [ -n "$AIB_IMAGE_REF" ] || fail "automotive-image-builder is required"
  [ -n "$HERMETO_IMAGE" ] || fail "hermeto-image is required"

  case "$BUILD_MODE" in
    bootc|package|disk) ;;
    *) fail "unknown build mode '$BUILD_MODE'; expected bootc, package, or disk" ;;
  esac
  case "$COMPRESSION" in
    gzip|xz) ;;
    *) fail "unknown compression '$COMPRESSION'; expected gzip or xz" ;;
  esac

  validate_boolean "build-disk-image" "$BUILD_DISK_IMAGE"
  validate_boolean "rebuild-builder" "$REBUILD_BUILDER"
  validate_boolean "use-persistent-cache" "$USE_PERSISTENT_CACHE"
  validate_boolean "reproducible" "$REPRODUCIBLE"
  validate_boolean "secure-build" "$SECURE_BUILD"
  if [ "$SECURE_BUILD" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
    [ "$BUILD_MODE" != "disk" ] || fail "secure/reproducible dependency locking is not supported for disk-only builds"
  fi
  validate_boolean "resolve-only" "$RESOLVE_ONLY"
  if [ "$RESOLVE_ONLY" = "true" ]; then
    [ "$BUILD_MODE" = "package" ] || [ "$BUILD_MODE" = "bootc" ] || fail "resolve-only requires package or bootc mode"
    [ "$SECURE_BUILD" = "false" ] && [ "$REPRODUCIBLE" = "false" ] && [ -z "$RESTORE_SOURCES_REF" ] || fail "resolve-only cannot consume restored or reproducible inputs"
  fi
  validate_boolean "hermeto-prefetch" "$HERMETO_PREFETCH"
  validate_boolean "insecure-registry" "$INSECURE_REGISTRY"
  [ -z "$SEED_REF" ] || validate_container_ref "$SEED_REF"
  [ -z "$SEED_PUBLISH_REF" ] || validate_container_ref "$SEED_PUBLISH_REF"

  validate_container_ref "$AIB_IMAGE_REF"
  [ -z "$BUILDER_IMAGE" ] || validate_container_ref "$BUILDER_IMAGE"
  [ -z "$CONTAINER_PUSH" ] || validate_container_ref "$CONTAINER_PUSH"

  if [ "$BUILD_MODE" = "disk" ]; then
    [ -n "$CONTAINER_REF" ] || fail "container-ref is required for disk mode"
    validate_container_ref "$CONTAINER_REF"
  fi
}

validate_config
start_workspace_sampler
NETWORK_RX_START=$(network_rx_bytes /proc/net)

NEEDS_DISK=false
case "$BUILD_MODE" in
  package|disk) NEEDS_DISK=true ;;
  bootc) [ "$BUILD_DISK_IMAGE" = "true" ] && NEEDS_DISK=true ;;
esac

NEEDS_PUSH=false
if [ "$BUILD_MODE" = "bootc" ] && [ -n "$CONTAINER_PUSH" ]; then
  NEEDS_PUSH=true
fi

PREPARES_BUILDER=false
PULLS_BUILDER=false
if [ "$BUILD_MODE" = "bootc" ] || [ "$BUILD_MODE" = "disk" ]; then
  if [ -z "$BUILDER_IMAGE" ] && [ -n "$CLUSTER_REGISTRY_ROUTE" ]; then
    PREPARES_BUILDER=true
    PULLS_BUILDER=true
  elif [ -n "$BUILDER_IMAGE" ]; then
    PULLS_BUILDER=true
  fi
fi

SPLIT_BUILD=false
if [ "$NEEDS_PUSH" = "true" ] && [ "$NEEDS_DISK" = "true" ]; then
  SPLIT_BUILD=true
fi

if [ "$NEEDS_PUSH" = "true" ] && [ -z "$BUILDER_IMAGE" ] && [ "$PREPARES_BUILDER" = "false" ]; then
  fail "container push requires builder-image or cluster-registry-route"
fi

ARCH="$TARGET_ARCH"
case "$ARCH" in
  arm64) ARCH="aarch64" ;;
  amd64) ARCH="x86_64" ;;
esac

SAFE_DISTRO="${DISTRO//[^[:alnum:]_.-]/_}"
SAFE_TARGET="${TARGET//[^[:alnum:]_.-]/_}"
# The ImageBuild CRD validates ARTIFACT_NAME as a single safe path segment.
CLEAN_NAME="${ARTIFACT_NAME:-${SAFE_DISTRO}-${SAFE_TARGET}}"

declare -a FORMAT_ARGS=()
case "$EXPORT_FORMAT" in
  "") FILE_EXTENSION=".raw" ;;
  image)
    FILE_EXTENSION=".raw"
    FORMAT_ARGS=(--format raw)
    ;;
  *)
    SAFE_FORMAT="${EXPORT_FORMAT//[^[:alnum:]_.-]/_}"
    FILE_EXTENSION=".${SAFE_FORMAT}"
    FORMAT_ARGS=(--format "$EXPORT_FORMAT")
    ;;
esac
EXPORT_FILE="${CLEAN_NAME}${FILE_EXTENSION}"

detect_stat_command
umask 0077

setup_container_config
setup_var_tmp
setup_cluster_auth

for result in IMAGE_URL IMAGE_DIGEST CHAINS-GIT_URL CHAINS-GIT_COMMIT ARTIFACT_INTEGRITY_DIGEST artifact-filename builder-image aib-version automotive-image-builder aib-command build-timing; do
  write_result "$result" ""
done

rm -rf "$WORKSPACE_PATH/.chains"

read_registry_creds "/workspace/registry-auth"
setup_registry_auth || echo "No custom registry auth found, using cluster auth only"
[ -n "$REGISTRY_AUTH_FILE" ] && export BUILDAH_REGISTRY_AUTH_FILE="$REGISTRY_AUTH_FILE"

MANIFEST_FILE=$(cat /tekton/results/manifest-file-path)
[ -n "$MANIFEST_FILE" ] || fail "no manifest file path provided"
[ -f "$MANIFEST_FILE" ] || fail "manifest file not found at $MANIFEST_FILE"
echo "Using manifest file: $MANIFEST_FILE"

prepare_build_directory() {
  if [ "$USE_PERSISTENT_CACHE" = "true" ]; then
    # Only this pod mounts the workspace's cache volume, so no fsGroup rewrites
    # the group and modes of the trees osbuild keeps in it.
    BUILD_DIR="$CACHE_PATH/aib-build"
    # The volume was once the build's shared workspace, and an fsGroup rewrote
    # the trees in its build-cache/. Drop everything from that layout.
    find "$CACHE_PATH" -mindepth 1 -maxdepth 1 ! -name aib-build ! -name lost+found -exec rm -rf -- {} +
    mkdir -p "$BUILD_DIR"
    echo "Using persistent build cache at $BUILD_DIR"
    find "$BUILD_DIR" -maxdepth 1 -name 'image_output--*' -exec rm -rf -- {} +
  else
    BUILD_DIR="/_build"
    chmod g-s "$BUILD_DIR" 2>/dev/null || true
  fi
}

select_single_referrer_digest() {
  python3 -c 'import json,sys; data=json.load(sys.stdin); refs=data.get("referrers", data.get("manifests", [])); len(refs) == 1 or sys.exit(f"restore requires exactly one {sys.argv[1]} referrer, found {len(refs)}"); print(refs[0]["digest"])' "$1"
}

restore_sources_if_requested() {
  [ -n "$RESTORE_SOURCES_REF" ] || return 0

  echo "Restoring sources from $RESTORE_SOURCES_REF"
  install_oras || fail "failed to install oras"

  local -a auth_flags=()
  if [ -n "$REGISTRY_AUTH_FILE" ] && [ -f "$REGISTRY_AUTH_FILE" ]; then
    auth_flags=(--registry-config "$REGISTRY_AUTH_FILE")
  fi

  local restore_subject="$RESTORE_SOURCES_REF"
  if [ "$SECURE_BUILD" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
    local subject_digest
    subject_digest=$(oras resolve "${auth_flags[@]}" "$RESTORE_SOURCES_REF") \
      || fail "failed to pin restore artifact"
    [[ "$subject_digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail "invalid restore artifact digest"
    restore_subject="${RESTORE_SOURCES_REF%%@*}@${subject_digest}"
  fi
  local sources_digest sources_repo sources_archive
  sources_digest=$(oras discover "${auth_flags[@]}" "$restore_subject" \
    --artifact-type "$OCI_REFERRER_TYPE_BUILD_SOURCES" --format json \
    | select_single_referrer_digest sources) \
    || fail "restore requires exactly one sources referrer for $RESTORE_SOURCES_REF"

  # Referrers belong to a digest subject. Drop a tag before constructing digest refs.
  sources_repo="${RESTORE_SOURCES_REF%%@*}"
  local last_component="${sources_repo##*/}"
  sources_repo="${sources_repo%/*}/${last_component%%:*}"
  RESTORE_TMPDIR=$(mktemp -d)
  oras pull "${auth_flags[@]}" "${sources_repo}@${sources_digest}" -o "$RESTORE_TMPDIR"
  if [ "$SECURE_BUILD" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
    local lock_digest
    lock_digest=$(oras discover "${auth_flags[@]}" "$restore_subject" \
      --artifact-type "$OCI_REFERRER_TYPE_AIB_LOCKFILE" --format json \
      | select_single_referrer_digest lockfile) \
      || fail "restore requires the recorded lockfile; refusing to resolve new dependencies"
    mkdir -p "$RESTORE_TMPDIR/lock"
    oras pull "${auth_flags[@]}" "${sources_repo}@${lock_digest}" -o "$RESTORE_TMPDIR/lock" \
      || fail "failed to restore dependency lockfile"
    [ -s "$RESTORE_TMPDIR/lock/aib.lock" ] || fail "restored lockfile is missing or empty"
    if [ -f "$AIB_LOCKFILE" ]; then
      cmp -s "$AIB_LOCKFILE" "$RESTORE_TMPDIR/lock/aib.lock" \
        || fail "supplied lockfile differs from the recorded restore lockfile"
    fi
    cp "$RESTORE_TMPDIR/lock/aib.lock" "$AIB_LOCKFILE"
  fi
  sources_archive=$(find "$RESTORE_TMPDIR" -name '*.tar.gz' -print -quit)
  [ -n "$sources_archive" ] || fail "no archive found after pulling sources referrer"

  mkdir -p "$BUILD_DIR/osbuild_store"
  tar --no-same-owner --no-same-permissions -xzf "$sources_archive" -C "$BUILD_DIR/osbuild_store"
  rm -rf "$RESTORE_TMPDIR"
  RESTORE_TMPDIR=""
  echo "Sources restored: $(find "$BUILD_DIR/osbuild_store/sources" -type f | wc -l) blobs"
}

# Seeds: an osbuild store of build roots that earlier builds of the tag published, mounted
# read-only. osbuild locks each object it loads, so seeded objects get their own lock and info
# and link their tree.
seed_builder() { rpm -q --qf '%{NEVRA}\n' osbuild automotive-image-builder | sort | paste -sd ' ' -; }

link_seed() {
  [ -n "$SEED_REF" ] || return 0
  local s="$BUILD_DIR/osbuild_store" o seeded have
  seeded=$(jq -er .builder "$SEED_PATH/seed.json") || fail "seed $SEED_REF has no seed.json"
  mkdir -p "$s/objects" "$s/sources"
  # Sources are named by their checksum, so any builder can use them. The
  # files input hard-links them into the build, so they are copied.
  cp -a "$SEED_PATH/sources/." "$s/sources/"
  have=$(seed_builder)
  if [ "$seeded" != "$have" ]; then
    SEED_RESULT=Rejected SEED_MESSAGE="seed was built by $seeded; this build runs $have"
    echo "WARNING: not using the trees of seed $SEED_REF: $SEED_MESSAGE"
    return 0
  fi
  for o in "$SEED_PATH"/objects/*; do
    o=${o##*/}
    mkdir "$s/objects/$o" && : > "$s/objects/$o/object.lock"
    cp -a "$SEED_PATH/objects/$o/object.info" "$s/objects/$o/"
    ln -s "$SEED_PATH/objects/$o/data" "$s/objects/$o/data"
  done
  SEED_RESULT=Offered
}

# save_only_build_root puts an osbuild on PATH that ignores the trees AIB asks
# it to save, other than the build root. They are for later builds in the same
# build directory, and this build is the only one in its own.
save_only_build_root() {
  local bin
  bin=$(mktemp -d /tmp/osbuild.XXXXXX)
  cat > "$bin/osbuild" <<EOF
#!/bin/bash
args=()
while [ "\$#" -gt 0 ]; do
  if [ "\$1" = --checkpoint ] && [ "\$2" != build ]; then shift 2; else args+=("\$1"); shift; fi
done
exec "$OSBUILD_PATH" "\${args[@]}"
EOF
  chmod +x "$bin/osbuild"
  PATH="$bin:$PATH"
}

# seed_build_root prints the ID of the build's build root: the tree of its
# manifest's build pipeline, which osbuild names by the pipeline's last stage.
seed_build_root() {
  osbuild --inspect "$BUILD_DIR/image.json" \
    | jq -er '[.pipelines[] | select(.name == "build")] | if length == 1 then .[0].stages[-1].id else error("no single build pipeline") end'
}

# seed_outcome finds the build root and whether the offered seed held it, in
# which case osbuild loaded it from the store instead of building it.
seed_outcome() {
  SEED_BUILD_ROOT=$(seed_build_root) || return 1
  [ "$SEED_RESULT" = Offered ] || return 0
  if [ -d "$SEED_PATH/objects/$SEED_BUILD_ROOT" ]; then
    SEED_RESULT=Hit
  else
    SEED_RESULT=Miss SEED_MESSAGE="the seed holds no build root for this build's manifest"
  fi
}

# seed_report is what the build reports about the seed it was offered.
seed_report() {
  [ -n "$SEED_REF" ] || { printf null; return 0; }
  jq -cn --arg result "$SEED_RESULT" --arg message "$SEED_MESSAGE" \
    '{result: $result} + (if $message == "" then {} else {message: $message} end)'
}

# seed_reference has AIB compose, in $1, a manifest for the build's distro,
# target and architecture with none of the build's own inputs, and keeps the
# variables it prints: they name the repositories a seed may hold packages
# from.
seed_reference() {
  printf 'name: seed-reference\n' > "$1/reference.aib.yml"
  aib-dev list-rpms --distro "$DISTRO" --target "$TARGET" --arch "$ARCH" --cache "$BUILD_DIR/dnf-cache" \
    --dump-variables "$1/reference.aib.yml" > "$1/reference.out"
}

# seed_published records what the build did with its build root: the result
# in $1, why it did not publish in $2 and the seed it published in $3. The
# reason is cut short, because it is a task result and a step's results share
# Tekton's 4 KiB termination message.
seed_published() {
  local message="${2:-}"
  SEED_PUBLICATION=$(jq -cn --arg result "$1" --arg message "${message:0:256}" --arg image "${3:-}" \
    '{result: $result} + (if $message == "" then {} else {message: $message} end) + (if $image == "" then {} else {image: $image} end)')
}

# A build whose build root was not in its seed adds it to the build roots of
# the seed it started from and pushes the layers the registry lacks, so nodes
# pull only those. A build that reused its build root publishes nothing. The
# image is built either way, so a seed that cannot be published is a warning.
# The build reports in SEED_PUBLICATION what it published, or why nothing.
publish_seed() {
  [ -n "$SEED_PUBLISH_REF" ] || return 0
  if [ -z "$SEED_BUILD_ROOT" ]; then
    seed_published Failed "no build root found in the build's osbuild manifest"
    return 0
  fi
  if [ "$SEED_RESULT" = Hit ]; then
    seed_published Reused
    return 0
  fi
  local t
  t=$(date +%s)
  push_seed "$BUILD_DIR/seed-publish" || echo "WARNING: did not publish the seed to $SEED_PUBLISH_REF"
  rm -rf "$BUILD_DIR/seed-publish"
  log_elapsed "Seed publication" "$t"
}

# seed_tag_digest prints the digest of the image the seed's tag names now. A
# tag never pushed names none: the registry answers "manifest unknown", which
# is how every seed starts and no error. A tag that cannot be read for another
# reason fails with a warning that says why.
seed_tag_digest() {
  local auth_file error inspected status=0
  auth_file=$(mktemp /tmp/seed-auth.XXXXXX)
  error=$(mktemp /tmp/seed-tag.XXXXXX)
  create_service_account_auth "${SEED_PUBLISH_REF%%/*}" "$auth_file"
  if inspected=$(skopeo inspect --no-tags "${SKOPEO_INSPECT_TLS_ARGS[@]}" --authfile="$auth_file" "docker://$SEED_PUBLISH_REF" 2> "$error"); then
    jq -r .Digest <<< "$inspected"
  elif ! grep -q 'manifest unknown' "$error"; then
    echo "WARNING: could not read the seed's tag $SEED_PUBLISH_REF: $(sed -E 's/^time="[^"]*" level=[a-z]+ msg="(.*)"$/\1/; s/\\"/"/g' "$error" | paste -sd ' ' -)" >&2
    status=1
  fi
  rm -f "$auth_file" "$error"
  return "$status"
}

# push_seed packs the seed in $1 and pushes it, unless the build used a
# repository of its own or the tag no longer names the seed the build started
# from. Where AIB cannot compose the reference, as without a subscription to
# the distro's repositories, only the mirrors the OperatorConfig shares count.
push_seed() {
  local d="$1" previous="" out state reason current
  [ -z "$SEED_REF" ] || previous="$SEED_PATH"
  mkdir -p "$d"
  if ! seed_reference "$d"; then
    echo "WARNING: AIB could not name the repositories of the distro and target; only the mirrors the OperatorConfig shares count"
    : > "$d/reference.out"
  fi
  out=$(python3 "$TASK_SCRIPTS_DIR/seed_publish.py" "$BUILD_DIR/osbuild_store" "$BUILD_DIR/image.json" "$SEED_BUILD_ROOT" \
    "$d/reference.out" "$SEED_REPOSITORIES" "$previous" "$(seed_builder)" "$AIB_IMAGE_PINNED" "$(date -u +%FT%TZ)" "$d/layout") \
    || { seed_published Failed "could not pack the seed"; return 1; }
  IFS=$'\t' read -r state reason <<< "$out"
  if [ "$state" != packed ]; then
    echo "seed: not published: $reason"
    seed_published "$state" "$reason"
    return 0
  fi
  # The seed adds this build's root to the seed the build started from, so
  # pushing over one another build published since would drop what that one
  # added. The registry cannot swap a tag only if it is unchanged, so this
  # checks just before the push; a later build, starting from the new seed,
  # adds this build root.
  current=$(seed_tag_digest) || { seed_published Failed "could not read the seed's tag $SEED_PUBLISH_REF"; return 1; }
  if [ "$current" != "${SEED_REF##*@}" ]; then
    reason="another build published to the tag after this build started"
    echo "seed: not published: $reason"
    seed_published Superseded "$reason"
    return 0
  fi
  copy_to_registry "oci:$d/layout" "$SEED_PUBLISH_REF" "$d/digest" \
    || { seed_published Failed "could not push the seed to $SEED_PUBLISH_REF"; return 1; }
  seed_published Published "" "${SEED_PUBLISH_REF%:*}@$(cat "$d/digest")"
}

prepare_build_directory
install_custom_ca_certs
link_seed

cd "$WORKSPACE_PATH" || exit 1

load_args_from_file() {
  local file="$1"
  local description="$2"
  local validator="$3"
  local -n result_array=$4

  [ -f "$file" ] || return 1

  echo "Loading $description from $file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    [ -z "$validator" ] || "$validator" "$line" "$description"
    result_array+=("$line")
  done < "$file"
  echo "Loaded ${#result_array[@]} items for $description"
}

load_custom_definitions "$MANIFEST_CONFIG_PATH/custom-definitions.env"

declare -a AIB_EXTRA_ARGS=()
if ! load_args_from_file "$MANIFEST_CONFIG_PATH/aib-extra-args.txt" "AIB extra args" "" AIB_EXTRA_ARGS; then
  echo "No AIB extra args file found"
fi

export SOURCE_METADATA_PATH="$WORKSPACE_PATH/.caib-source/source.json"
if [ -f "$SOURCE_METADATA_PATH" ]; then
  source_url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["url"])' "$SOURCE_METADATA_PATH")
  source_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$SOURCE_METADATA_PATH")
  write_result CHAINS-GIT_URL "$source_url"
  write_result CHAINS-GIT_COMMIT "$source_commit"
fi
LOCKFILE_PATH="$MANIFEST_CONFIG_PATH/aib.lock"
if [ -f "$MANIFEST_CONFIG_PATH/git-manifest-path" ]; then
  LOCKFILE_PATH="$WORKSPACE_PATH/.caib-source/repository/$(cat "$WORKSPACE_PATH/.caib-source/lockfile-path")"
fi

resolve_dependency_lock() {
  local resolver=aib-dev
  [ "$BUILD_MODE" != "bootc" ] || resolver=aib
  local -a reproducible_args=()
  if [ "$USE_PERSISTENT_CACHE" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
    reproducible_args=(--define "reproducible_image=true")
  fi
  local -a resolve_command=("$resolver" resolve --distro "$DISTRO" --target "$TARGET" --arch "$ARCH"
    "${reproducible_args[@]}" "${CUSTOM_DEFS_ARGS[@]}" "${AIB_EXTRA_ARGS[@]}"
    --output "$AIB_LOCKFILE" "$MANIFEST_FILE")
  local resolve_command_text
  printf -v resolve_command_text '%q ' "${resolve_command[@]}"
  write_result aib-command "$resolve_command_text"
  "${resolve_command[@]}" || fail "AIB dependency resolution failed"
  [ -s "$AIB_LOCKFILE" ] || fail "AIB did not produce a lockfile"
}

AIB_LOCKFILE="$WORKSPACE_PATH/aib.lock"
rm -f "$AIB_LOCKFILE"
if [ "$RESOLVE_ONLY" = "true" ]; then
  if [ ! -f "$MANIFEST_CONFIG_PATH/git-manifest-path" ]; then
    [ ! -f "$LOCKFILE_PATH" ] || fail "resolve-only cannot consume a lockfile"
  fi
  resolve_dependency_lock
  write_result artifact-filename "aib.lock"
  write_result ARTIFACT_INTEGRITY_DIGEST "$(compute_artifact_digest "" "$AIB_LOCKFILE")"
  write_result automotive-image-builder "$AIB_IMAGE_REF"
  write_result aib-version "$(aib --version)"
  echo "Dependency lockfile generated successfully"
  exit 0
fi

if [ -f "$LOCKFILE_PATH" ]; then
  cp "$LOCKFILE_PATH" "$AIB_LOCKFILE"
fi
restore_sources_if_requested
if [ "$SECURE_BUILD" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
  if [ ! -f "$AIB_LOCKFILE" ]; then
    [ -z "$RESTORE_SOURCES_REF" ] || fail "restore requires a recorded lockfile"
    resolve_dependency_lock
  fi
  [ -s "$AIB_LOCKFILE" ] || fail "secure/reproducible build requires a nonempty lockfile"
  HERMETO_PREFETCH=true
fi
prepare_locked_rpms_with_hermeto \
  "$AIB_LOCKFILE" "$BUILD_DIR" "$WORKSPACE_PATH" "$RESTORE_SOURCES_REF"
setup_osbuild

declare -a LOCKFILE_ARGS=()
if [ -f "$AIB_LOCKFILE" ]; then
  LOCKFILE_ARGS=(--lockfile "$AIB_LOCKFILE")
fi

declare -a ROOT_PASSWORD_ARGS=()
ROOT_PASSWORD_FILE="$MANIFEST_CONFIG_PATH/root-password.txt"
if [ -s "$ROOT_PASSWORD_FILE" ]; then
  ROOT_PASSWORD_ARGS=(--root-password "file:${ROOT_PASSWORD_FILE}")
  echo "Root password override configured"
fi

declare -a SKOPEO_COPY_TLS_ARGS=()
declare -a SKOPEO_INSPECT_TLS_ARGS=()
if [ "$INSECURE_REGISTRY" = "true" ]; then
  SKOPEO_COPY_TLS_ARGS=(--src-tls-verify=false --dest-tls-verify=false)
  SKOPEO_INSPECT_TLS_ARGS=(--tls-verify=false)
fi

copy_from_registry() {
  local ref="$1" destination="$2"

  if skopeo copy "${SKOPEO_COPY_TLS_ARGS[@]}" "docker://$ref" "$destination" 2>/dev/null; then
    return 0
  fi

  [ -f "$REGISTRY_AUTH_FILE" ] || return 1
  skopeo copy "${SKOPEO_COPY_TLS_ARGS[@]}" --authfile="$REGISTRY_AUTH_FILE" \
    "docker://$ref" "$destination"
}

copy_cluster_image() {
  local ref="$1" destination="$2"
  local registry_host="${ref%%/*}"
  local auth_file
  auth_file=$(mktemp /tmp/cluster-registry-auth.XXXXXX)
  create_service_account_auth "$registry_host" "$auth_file"
  if ! skopeo copy "${SKOPEO_COPY_TLS_ARGS[@]}" --authfile="$auth_file" \
    "docker://$ref" "$destination"; then
    rm -f "$auth_file"
    return 1
  fi
  rm -f "$auth_file"
}

pull_registry_image() {
  local ref="$1" destination="$2"
  local registry_host="${ref%%/*}"
  local route_host="${CLUSTER_REGISTRY_ROUTE%%/*}"

  if [ "$registry_host" = "$INTERNAL_REGISTRY" ] || { [ -n "$route_host" ] && [ "$registry_host" = "$route_host" ]; }; then
    copy_cluster_image "$ref" "$destination"
  else
    copy_from_registry "$ref" "$destination"
  fi
}

copy_to_registry() {
  local source="$1" destination="$2" digest_file="${3:-}" preserve_digests="${4:-false}"
  local -a args=("${SKOPEO_COPY_TLS_ARGS[@]}")
  local registry_host="${destination%%/*}"
  local route_host="${CLUSTER_REGISTRY_ROUTE%%/*}"
  local auth_file=""

  [ -z "$digest_file" ] || args+=(--digestfile "$digest_file")
  [ "$preserve_digests" != "true" ] || args+=(--preserve-digests)
  if [ "$registry_host" = "$INTERNAL_REGISTRY" ] || { [ -n "$route_host" ] && [ "$registry_host" = "$route_host" ]; }; then
    auth_file=$(mktemp /tmp/registry-push-auth.XXXXXX)
    create_service_account_auth "$registry_host" "$auth_file"
  elif [ -f "$REGISTRY_AUTH_FILE" ]; then
    auth_file="$REGISTRY_AUTH_FILE"
  fi
  [ -z "$auth_file" ] || args+=(--authfile="$auth_file")

  if ! skopeo copy "${args[@]}" "$source" "docker://$destination"; then
    if [ -n "$auth_file" ] && [ "$auth_file" != "$REGISTRY_AUTH_FILE" ]; then
      rm -f "$auth_file"
    fi
    return 1
  fi
  if [ -n "$auth_file" ] && [ "$auth_file" != "$REGISTRY_AUTH_FILE" ]; then
    rm -f "$auth_file"
  fi
}

# SYNC: keep in sync with internal/buildapi/progress.go (estimateBuildSteps).
PROGRESS_TOTAL=3
STEP_BUILD=2
STEP_FINALIZE=3
if [ "$PREPARES_BUILDER" = "true" ]; then
  PROGRESS_TOTAL=$((PROGRESS_TOTAL + 1))
  STEP_BUILD=$((STEP_BUILD + 1))
  STEP_FINALIZE=$((STEP_FINALIZE + 1))
fi
if [ "$PULLS_BUILDER" = "true" ]; then
  PROGRESS_TOTAL=$((PROGRESS_TOTAL + 1))
  STEP_BUILD=$((STEP_BUILD + 1))
  STEP_FINALIZE=$((STEP_FINALIZE + 1))
fi
if [ "$NEEDS_PUSH" = "true" ]; then
  PROGRESS_TOTAL=$((PROGRESS_TOTAL + 1))
  STEP_FINALIZE=$((STEP_FINALIZE + 1))
fi
if [ "$NEEDS_DISK" = "true" ]; then
  PROGRESS_TOTAL=$((PROGRESS_TOTAL + 1))
  STEP_FINALIZE=$((STEP_FINALIZE + 1))
fi

emit_progress "Preparing build" 1 "$PROGRESS_TOTAL"

BOOTC_CONTAINER_NAME="${CONTAINER_PUSH:-localhost/aib-build:${DISTRO}-${TARGET}}"
BUILDER_CACHE_TAG=$(builder_cache_tag "$AIB_IMAGE_REF" "$DISTRO" "$TARGET_ARCH" "${CUSTOM_DEFS_ARGS[@]}")
LOCAL_BUILDER_IMAGE="localhost/aib-build:${BUILDER_CACHE_TAG}"

declare -a BUILD_CONTAINER_ARGS=()

prepare_builder_if_needed() {
  local target_builder_image registry_host builder_repo published_repo pull_ref
  local -a builder_args=(--build-dir "$BUILD_DIR" --cache "$BUILD_DIR/dnf-cache"
    --distro "$DISTRO" "${CUSTOM_DEFS_ARGS[@]}")
  if [ "$PREPARES_BUILDER" = "true" ]; then
    # Registry I/O goes through builder_repo; BUILDER_IMAGE keeps the route host.
    registry_host=$(builder_registry_host "$CLUSTER_REGISTRY_ROUTE")
    builder_repo="${registry_host}/${NAMESPACE}/aib-build"
    published_repo="${CLUSTER_REGISTRY_ROUTE}/${NAMESPACE}/aib-build"
    target_builder_image="${builder_repo}:${BUILDER_CACHE_TAG}"
    echo "Builder cache registry: $registry_host"
    BUILDER_AUTH_FILE=$(mktemp /tmp/builder-registry-auth.XXXXXX)
    create_service_account_auth "$registry_host" "$BUILDER_AUTH_FILE"

    emit_progress "Preparing builder" 2 "$PROGRESS_TOTAL"
    if [ "$SECURE_BUILD" = "true" ]; then
      echo "WARNING: bootc helper builder preparation is not covered by the application lockfile; only final AIB assembly is network-isolated"
    fi
    refresh_builder_image "$target_builder_image" "$published_repo" "$LOCAL_BUILDER_IMAGE" "$BUILDER_AUTH_FILE" "${builder_args[@]}"
  fi

  if [ "$PULLS_BUILDER" = "true" ]; then
    emit_progress "Pulling builder image" $((STEP_BUILD - 1)) "$PROGRESS_TOTAL"
    if [ "$PREPARES_BUILDER" = "true" ]; then
      pull_ref=$(builder_digest_ref "$builder_repo" "${BUILDER_IMAGE##*@}")
    else
      case "$BUILDER_IMAGE" in
        "$CLUSTER_REGISTRY_ROUTE/$NAMESPACE/aib-build@sha256:"*|"$INTERNAL_REGISTRY/$NAMESPACE/aib-build@sha256:"*|\
        "$CLUSTER_REGISTRY_ROUTE/$NAMESPACE/aib-build:"*|"$INTERNAL_REGISTRY/$NAMESPACE/aib-build:"*)
          BUILDER_AUTH_FILE=$(mktemp /tmp/builder-registry-auth.XXXXXX)
          create_service_account_auth "${BUILDER_IMAGE%%/*}" "$BUILDER_AUTH_FILE"
          if [[ "$BUILDER_IMAGE" != *@* ]]; then
            local digest
            digest=$(skopeo inspect "${SKOPEO_INSPECT_TLS_ARGS[@]}" --authfile="$BUILDER_AUTH_FILE" \
              --format '{{.Digest}}' "docker://$BUILDER_IMAGE")
            BUILDER_IMAGE=$(builder_digest_ref "$BUILDER_IMAGE" "$digest")
          fi
          pin_builder_image "$BUILDER_IMAGE" "$BUILDER_AUTH_FILE"
          rm -f "$BUILDER_AUTH_FILE"
          BUILDER_AUTH_FILE=""
          ;;
      esac
      # Take the reference after digest resolution so a moved tag cannot swap the helper.
      pull_ref="$BUILDER_IMAGE"
    fi
    echo "Pulling builder image: $pull_ref"
    # Pull the pinned registry manifest even after preparing locally: pushing may
    # convert the manifest, and the consumed helper must match its recorded digest.
    if ! pull_registry_image "$pull_ref" "containers-storage:$LOCAL_BUILDER_IMAGE"; then
      if [ "$PREPARES_BUILDER" != "true" ]; then
        fail "could not pull builder: $pull_ref"
      fi
      echo "WARNING: could not pull prepared builder; rebuilding: $pull_ref" >&2
      REBUILD_BUILDER=true refresh_builder_image "$target_builder_image" "$published_repo" "$LOCAL_BUILDER_IMAGE" "$BUILDER_AUTH_FILE" "${builder_args[@]}"
      pull_ref=$(builder_digest_ref "$builder_repo" "${BUILDER_IMAGE##*@}")
      pull_registry_image "$pull_ref" "containers-storage:$LOCAL_BUILDER_IMAGE" || fail "could not pull rebuilt builder: $pull_ref"
    fi
    BUILD_CONTAINER_ARGS=(--build-container "$LOCAL_BUILDER_IMAGE")
  fi
  if [ -n "$BUILDER_AUTH_FILE" ]; then
    rm -f "$BUILDER_AUTH_FILE"
    BUILDER_AUTH_FILE=""
  fi
  write_result builder-image "$BUILDER_IMAGE"
}

prepare_builder_if_needed

configure_compressor() {
  case "$COMPRESSION" in
    gzip)
      if command -v pigz >/dev/null 2>&1; then
        GZIP_COMPRESSOR="pigz"
      elif command -v gzip >/dev/null 2>&1; then
        GZIP_COMPRESSOR="gzip"
      else
        fail "gzip compression requested but neither pigz nor gzip is installed in $AIB_IMAGE_REF"
      fi
      EXT_FILE=".gz"
      EXT_DIR=".tar.gz"
      ;;
    xz)
      command -v xz >/dev/null 2>&1 || fail "xz compression requested but xz is not installed in $AIB_IMAGE_REF"
      EXT_FILE=".xz"
      EXT_DIR=".tar.xz"
      ;;
  esac
}

if [ "$NEEDS_DISK" = "true" ]; then
  configure_compressor
fi

start_aib_metadata_capture() {
  rm -f /tmp/aib-version.txt /tmp/aib-pinned.txt
  (
    aib --version 2>&1 | head -1 | tr -d '\r\n' | sed 's/^aib //' > /tmp/aib-version.txt 2>/dev/null || true

    local -a inspect_args=("${SKOPEO_INSPECT_TLS_ARGS[@]}")
    [ ! -f "$REGISTRY_AUTH_FILE" ] || inspect_args+=(--authfile="$REGISTRY_AUTH_FILE")
    local digest
    digest=$(skopeo inspect "${inspect_args[@]}" --format '{{.Digest}}' "docker://${AIB_IMAGE_REF}" 2>/dev/null || true)
    if [ -n "$digest" ]; then
      case "$AIB_IMAGE_REF" in
        *@*) printf '%s' "$AIB_IMAGE_REF" > /tmp/aib-pinned.txt ;;
        *)
          local base
          base=$(printf '%s' "$AIB_IMAGE_REF" | sed 's/:[^/]*$//')
          printf '%s@%s' "$base" "$digest" > /tmp/aib-pinned.txt
          ;;
      esac
    else
      printf '%s' "$AIB_IMAGE_REF" > /tmp/aib-pinned.txt
    fi
  ) &
  AIB_METADATA_PID=$!
}

finish_aib_metadata_capture() {
  [ "$AIB_METADATA_FINISHED" = "false" ] || return 0

  wait "$AIB_METADATA_PID" 2>/dev/null || true
  AIB_METADATA_PID=""
  AIB_VERSION=$(cat /tmp/aib-version.txt 2>/dev/null || true)
  AIB_IMAGE_PINNED=$(cat /tmp/aib-pinned.txt 2>/dev/null || printf '%s' "$AIB_IMAGE_REF")
  write_result aib-version "$AIB_VERSION"
  write_result automotive-image-builder "$AIB_IMAGE_PINNED"
  AIB_METADATA_FINISHED=true
  echo "AIB image reference: $AIB_IMAGE_PINNED"
}

start_aib_metadata_capture

declare -a COMMON_BUILD_ARGS=(
  --build-dir="$BUILD_DIR"
  --cache="$BUILD_DIR/dnf-cache"
  --osbuild-manifest="$BUILD_DIR/image.json"
)
if [ "$USE_PERSISTENT_CACHE" = "true" ]; then
  COMMON_BUILD_ARGS+=(--define "reproducible_image=true" --cache-max-size=unlimited)
elif [ "$REPRODUCIBLE" = "true" ]; then
  COMMON_BUILD_ARGS+=(--define "reproducible_image=true")
fi
# A build that may publish its build root needs osbuild to save it, and osbuild saves no tree in a
# build directory AIB did not create unless given a size.
if [ -n "$SEED_PUBLISH_REF" ]; then
  COMMON_BUILD_ARGS+=(--cache-max-size=unlimited)
  save_only_build_root
fi

run_aib_command() {
  run_aib_command_impl true "$@"
}

run_aib_followup_command() {
  run_aib_command_impl false "$@"
}

prefetch_locked_sources() {
  [ "$AIB_SOURCE_PREFETCH_REQUIRED" = "true" ] || return 0

  local binary="$1"
  shift
  local -a command=("$binary" --verbose build --dry-run "$@")
  if [ -n "$RESTORE_SOURCES_REF" ]; then
    command=(unshare --net -- "${command[@]}")
    echo "Checking restored locked sources without network access"
  else
    echo "Prefetching non-RPM locked sources with AIB before offline assembly"
  fi
  "${command[@]}" || fail "AIB locked source prefetch failed"
  verify_locked_non_rpm_sources "$AIB_LOCKFILE" "$BUILD_DIR/osbuild_store/sources" \
    || fail "locked non-RPM source verification failed"
}

run_aib_command_impl() {
  local record_result="$1"
  shift
  local description="$1"
  shift
  local -a command=("$@")

  if [ "$AIB_BUILD_NETWORK_DISABLED" = "true" ]; then
    command=(unshare --net -- "${command[@]}")
    echo "AIB build network disabled; locked RPMs must come from the osbuild source store"
  fi

  if [ "$record_result" = "true" ]; then
    AIB_COMMAND=$(printf '%q ' "${command[@]}")
    AIB_COMMAND="${AIB_COMMAND% }"
    write_result aib-command "$AIB_COMMAND"
  fi
  echo "$description"
  emit_progress "Building image" "$STEP_BUILD" "$PROGRESS_TOTAL"
  "${command[@]}"
}

annotate_oci_image() {
  local oci_dir="$1"
  python3 - "$oci_dir" "$BUILDER_IMAGE" "$AIB_VERSION" "$AIB_IMAGE_PINNED" "$AIB_COMMAND" \
    "$OCI_ANN_BUILDER_IMAGE" "$OCI_ANN_AIB_VERSION" "$OCI_ANN_AUTOMOTIVE_IMAGE_BUILDER" "$OCI_ANN_AIB_COMMAND" <<'PYEOF'
import hashlib
import json
import os
import sys
from pathlib import Path


def update_blob(oci_dir, old_digest, data):
    content = json.dumps(data, indent=2).encode()
    new_digest = f"sha256:{hashlib.sha256(content).hexdigest()}"
    blob_path = Path(oci_dir) / "blobs" / "sha256"
    old_path = blob_path / old_digest.split(":", 1)[1]
    new_path = blob_path / new_digest.split(":", 1)[1]
    new_path.write_bytes(content)
    if old_path != new_path:
        old_path.unlink()
    return new_digest, len(content)


oci_dir, builder_image, aib_version, aib_image, aib_command = sys.argv[1:6]
key_builder, key_aib_version, key_aib_image, key_aib_command = sys.argv[6:10]

index_path = Path(oci_dir) / "index.json"
index = json.loads(index_path.read_text())
manifest_entry = index["manifests"][0]
manifest_path = Path(oci_dir) / "blobs" / manifest_entry["digest"].replace(":", "/")
manifest = json.loads(manifest_path.read_text())
config_path = Path(oci_dir) / "blobs" / manifest["config"]["digest"].replace(":", "/")
config = json.loads(config_path.read_text())

labels = config.setdefault("config", {}).setdefault("Labels", {})
labels[key_builder] = builder_image
if aib_version:
    labels[key_aib_version] = aib_version
if aib_image:
    labels[key_aib_image] = aib_image
if aib_command:
    labels[key_aib_command] = aib_command
source_annotations = {}
source_path = Path(os.environ.get("SOURCE_METADATA_PATH", "/nonexistent"))
if source_path.is_file():
    source = json.loads(source_path.read_text())
    source_annotations = {os.environ["OCI_ANN_SOURCE"]: source["url"], os.environ["OCI_ANN_REVISION"]: source["commit"]}
labels.update(source_annotations)
manifest["config"]["digest"], manifest["config"]["size"] = update_blob(
    oci_dir, manifest["config"]["digest"], config
)

annotations = manifest.setdefault("annotations", {})
annotations.update(source_annotations)
annotations[key_builder] = builder_image
if aib_version:
    annotations[key_aib_version] = aib_version
if aib_image:
    annotations[key_aib_image] = aib_image
if aib_command:
    annotations[key_aib_command] = aib_command
manifest_entry["digest"], manifest_entry["size"] = update_blob(
    oci_dir, manifest_entry["digest"], manifest
)
index_path.write_text(json.dumps(index, indent=2))
PYEOF
}

prepare_container_image() {
  [ "$NEEDS_PUSH" = "true" ] || return 0
  [ -n "$BUILDER_IMAGE" ] || fail "builder image is required to annotate the bootc container"

  finish_aib_metadata_capture
  rm -f "$CONTAINER_PUSH_DIGEST_FILE"
  CONTAINER_OCI_DIR=$(mktemp -d /tmp/bootc-oci.XXXXXX)
  local prepare_start copy_done
  prepare_start=$(date +%s)
  skopeo copy "containers-storage:$BOOTC_CONTAINER_NAME" "oci:${CONTAINER_OCI_DIR}:latest"
  copy_done=$(date +%s)
  log_elapsed "Container copy to OCI" "$prepare_start" "$copy_done"

  annotate_oci_image "$CONTAINER_OCI_DIR"
  CONTAINER_IMAGE_BYTES=$(oci_image_bytes "$CONTAINER_OCI_DIR")
  log_elapsed "Container annotation" "$copy_done"
  CONTAINER_IMAGE_DIGEST=$(skopeo inspect --format '{{.Digest}}' "oci:${CONTAINER_OCI_DIR}:latest")
  [ -n "$CONTAINER_IMAGE_DIGEST" ] || fail "prepared container has no digest"

  log_elapsed "Container preparation" "$prepare_start"
}

import_container_for_disk() {
  local import_start local_digest
  import_start=$(date +%s)
  # Import the same annotated manifest while the push reads the OCI directory,
  # keeping the OTA tag on the local image used for disk conversion.
  skopeo copy --preserve-digests "oci:${CONTAINER_OCI_DIR}:latest" "containers-storage:$BOOTC_CONTAINER_NAME"
  local_digest=$(skopeo inspect --format '{{.Digest}}' "containers-storage:$BOOTC_CONTAINER_NAME")
  [ "$local_digest" = "$CONTAINER_IMAGE_DIGEST" ] \
    || fail "disk source digest differs from prepared container: expected $CONTAINER_IMAGE_DIGEST, got $local_digest"
  log_elapsed "Container import to storage" "$import_start"
}

start_container_push() {
  [ "$NEEDS_PUSH" = "true" ] || return 0
  emit_progress "Pushing container" $((STEP_BUILD + 1)) "$PROGRESS_TOTAL"
  local oci_dir="$CONTAINER_OCI_DIR"

  (
    local push_start
    push_start=$(date +%s)
    copy_to_registry "oci:${oci_dir}:latest" "$CONTAINER_PUSH" "$CONTAINER_PUSH_DIGEST_FILE" "$SPLIT_BUILD"
    log_elapsed "Container registry push" "$push_start"
  ) &
  CONTAINER_PUSH_PID=$!
}

wait_for_container_push() {
  [ -n "$CONTAINER_PUSH_PID" ] || return 0
  echo "Waiting for container push"
  wait "$CONTAINER_PUSH_PID" || fail "container push failed"
  CONTAINER_PUSH_PID=""
  local pushed_digest
  pushed_digest=$(cat "$CONTAINER_PUSH_DIGEST_FILE" 2>/dev/null || true)
  [ -n "$pushed_digest" ] || fail "container push completed without a digest"
  if [ "$SPLIT_BUILD" = "true" ] && [ "$pushed_digest" != "$CONTAINER_IMAGE_DIGEST" ]; then
    fail "pushed digest differs from prepared container: expected $CONTAINER_IMAGE_DIGEST, got $pushed_digest"
  fi
  rm -rf "$CONTAINER_OCI_DIR"
  CONTAINER_OCI_DIR=""
}

run_bootc() {
  local -a disk_output_args=()
  if [ "$NEEDS_DISK" = "true" ] && [ "$SPLIT_BUILD" = "false" ]; then
    disk_output_args=("/output/${EXPORT_FILE}")
  fi

  local -a build_args=(
    --distro "$DISTRO"
    --target "$TARGET"
    --arch="$ARCH"
    "${COMMON_BUILD_ARGS[@]}"
  )
  if [ "$SPLIT_BUILD" = "false" ]; then
    build_args+=("${FORMAT_ARGS[@]}")
  fi
  build_args+=(
    "${BUILD_CONTAINER_ARGS[@]}"
    "${CUSTOM_DEFS_ARGS[@]}"
    "${AIB_EXTRA_ARGS[@]}"
    "${LOCKFILE_ARGS[@]}"
    "${ROOT_PASSWORD_ARGS[@]}"
    "$MANIFEST_FILE"
    "$BOOTC_CONTAINER_NAME"
    "${disk_output_args[@]}"
  )

  local -a command=(aib --verbose build "${build_args[@]}")
  prefetch_locked_sources aib "${build_args[@]}"
  run_aib_command "Running bootc build" "${command[@]}"
  prepare_container_image
  start_container_push

  if [ "$SPLIT_BUILD" = "true" ]; then
    import_container_for_disk
    local disk_start
    disk_start=$(date +%s)
    # Conversion consumes the prepared image and remains network-isolated,
    # but the primary build command is the provenance-bearing operation.
    run_aib_followup_command "Creating disk image" aib --verbose to-disk-image \
      "${FORMAT_ARGS[@]}" \
      "${BUILD_CONTAINER_ARGS[@]}" \
      "${AIB_EXTRA_ARGS[@]}" \
      "$BOOTC_CONTAINER_NAME" \
      "/output/${EXPORT_FILE}"
    log_elapsed "Disk creation" "$disk_start"
  fi
}

run_traditional() {
  local -a build_args=(
    "${CUSTOM_DEFS_ARGS[@]}"
    --distro "$DISTRO"
    --target "$TARGET"
    --arch="$ARCH"
    "${FORMAT_ARGS[@]}"
    "${COMMON_BUILD_ARGS[@]}"
    "${AIB_EXTRA_ARGS[@]}"
    "${LOCKFILE_ARGS[@]}"
    "${ROOT_PASSWORD_ARGS[@]}"
    "$MANIFEST_FILE"
    "/output/${EXPORT_FILE}"
  )
  local -a command=(aib-dev --verbose build "${build_args[@]}")
  prefetch_locked_sources aib-dev "${build_args[@]}"
  run_aib_command "Running $BUILD_MODE build" "${command[@]}"
}

run_disk() {
  echo "Pulling source container: $CONTAINER_REF"
  pull_registry_image "$CONTAINER_REF" "containers-storage:$CONTAINER_REF"

  local -a command=(
    aib --verbose to-disk-image
    "${FORMAT_ARGS[@]}"
    "${BUILD_CONTAINER_ARGS[@]}"
    "${AIB_EXTRA_ARGS[@]}"
    "$CONTAINER_REF"
    "/output/${EXPORT_FILE}"
  )
  run_aib_command "Running disk build" "${command[@]}"
}

AIB_INVOKE_TIME=$(date +%s)
log_elapsed "Setup phase" "$BUILD_START_TIME" "$AIB_INVOKE_TIME"

case "$BUILD_MODE" in
  bootc) run_bootc ;;
  package) run_traditional ;;
  disk) run_disk ;;
esac

AIB_END_TIME=$(date +%s)
log_elapsed "AIB build phase" "$AIB_INVOKE_TIME" "$AIB_END_TIME"
finish_aib_metadata_capture
# The image is built: a build root that cannot be found leaves the seed Offered.
[ -z "$SEED_REF$SEED_PUBLISH_REF" ] || seed_outcome || echo "WARNING: no build root found in $BUILD_DIR/image.json"
SEED_OUTCOME=$(seed_report)

compress_stream() {
  case "$COMPRESSION" in
    gzip) "$GZIP_COMPRESSOR" -c ;;
    xz) xz -T0 -c ;;
  esac
}

compress_file_atomic() {
  local source="$1" destination="$2"
  local temporary="${destination}.tmp.$$"
  rm -f "$temporary"

  if ! compress_stream < "$source" > "$temporary"; then
    rm -f "$temporary"
    return 1
  fi
  mv "$temporary" "$destination"
}

tar_path_atomic() {
  local root="$1" relative_path="$2" destination="$3"
  local temporary="${destination}.tmp.$$"
  rm -f "$temporary"

  if ! tar -C "$root" -cf - "$relative_path" | compress_stream > "$temporary"; then
    rm -f "$temporary"
    return 1
  fi
  mv "$temporary" "$destination"
}

finalize_directory_artifact() {
  local source="$1"
  local final_compressed_name="${EXPORT_FILE}${EXT_DIR}"
  local parts_dir="$WORKSPACE_PATH/${final_compressed_name}-parts"
  local parts_count=0 item base uncompressed_size
  local -a items=()

  rm -rf "$parts_dir"
  mkdir -p "$parts_dir"

  shopt -s nullglob dotglob
  items=("$source"/*)
  shopt -u nullglob dotglob

  for item in "${items[@]}"; do
    base=$(basename "$item")
    if [ -f "$item" ]; then
      uncompressed_size=$($GET_SIZE_CMD "$item" 2>/dev/null || true)
      compress_file_atomic "$item" "$parts_dir/${base}${EXT_FILE}" \
        || fail "failed to compress $item"
      if [ -n "$uncompressed_size" ]; then
        printf '%s\n' "$uncompressed_size" > "$parts_dir/${base}${EXT_FILE}.size"
      fi
      parts_count=$((parts_count + 1))
    elif [ -d "$item" ]; then
      tar_path_atomic /output "${EXPORT_FILE}/${base}" "$parts_dir/${base}${EXT_DIR}" \
        || fail "failed to archive $item"
      parts_count=$((parts_count + 1))
    fi
  done

  if [ "$parts_count" -gt 0 ]; then
    FINAL_NAME="$final_compressed_name"
  else
    rm -rf "$parts_dir"
    tar_path_atomic /output "$EXPORT_FILE" "$WORKSPACE_PATH/$final_compressed_name" \
      || fail "failed to archive $source"
    ln -sfn "$final_compressed_name" "$WORKSPACE_PATH/disk.img"
    FINAL_NAME="$final_compressed_name"
  fi

  rm -rf "$source"
}

finalize_artifact() {
  FINAL_NAME=""

  if [ "$NEEDS_DISK" = "true" ]; then
    local source="/output/${EXPORT_FILE}"
    [ -e "$source" ] || fail "expected disk artifact was not created at $source"
    emit_progress "Compressing artifacts" $((STEP_FINALIZE - 1)) "$PROGRESS_TOTAL"

    if [ -d "$source" ]; then
      finalize_directory_artifact "$source"
    else
      compress_file_atomic "$source" "$WORKSPACE_PATH/${EXPORT_FILE}${EXT_FILE}" \
        || fail "failed to compress $source"
      rm -f "$source"
      ln -sfn "${EXPORT_FILE}${EXT_FILE}" "$WORKSPACE_PATH/disk.img"
      FINAL_NAME="${EXPORT_FILE}${EXT_FILE}"
    fi
  elif [ "$NEEDS_PUSH" = "true" ]; then
    FINAL_NAME="container:$CONTAINER_PUSH"
  else
    echo "Build completed without a requested export"
  fi

  write_result artifact-filename "$FINAL_NAME"
  cp "$BUILD_DIR/image.json" "$WORKSPACE_PATH/image.json" || echo "Failed to copy image.json"
}

finalize_artifact

record_artifact_integrity() {
  [ -n "$FINAL_NAME" ] || return 0
  [ "$FINAL_NAME" != "container:$CONTAINER_PUSH" ] || return 0

  local parts_dir="$WORKSPACE_PATH/${FINAL_NAME}-parts"
  if [ -d "$parts_dir" ]; then
    case "$TARGET" in
      ride4*|ridesx4*)
        local a_file b_file
        for a_file in "$parts_dir"/boot_a.* "$parts_dir"/abl_a.*; do
          [ -f "$a_file" ] || continue
          b_file="${a_file/_a./_b.}"
          if [ ! -f "$b_file" ]; then
            cp "$a_file" "$b_file"
          fi
        done
        ;;
    esac
  fi

  local digest
  digest=$(compute_artifact_digest "$parts_dir" "$WORKSPACE_PATH/$FINAL_NAME")
  if [ -n "$digest" ]; then
    echo "Artifact integrity digest: $digest"
    write_result ARTIFACT_INTEGRITY_DIGEST "$digest"
  fi
}

record_artifact_integrity

write_container_results() {
  [ "$NEEDS_PUSH" = "true" ] || return 0

  local pushed_digest result_path
  pushed_digest=$(cat "$CONTAINER_PUSH_DIGEST_FILE" 2>/dev/null || true)
  [ -n "$pushed_digest" ] || fail "container push completed without a digest"

  if [ "$SECURE_BUILD" = "true" ] || [ "$REPRODUCIBLE" = "true" ]; then
    install_oras || fail "failed to install oras for lockfile publication"
    local -a attach_args=()
    if [ -n "$REGISTRY_AUTH_FILE" ] && [ -f "$REGISTRY_AUTH_FILE" ]; then
      attach_args+=(--registry-config "$REGISTRY_AUTH_FILE")
    fi
    [ -s "$AIB_LOCKFILE" ] || fail "missing build lockfile"
    oras attach --disable-path-validation "${attach_args[@]}" \
      --artifact-type "$OCI_REFERRER_TYPE_AIB_LOCKFILE" \
      "${CONTAINER_PUSH}@${pushed_digest}" "$AIB_LOCKFILE:$OCI_REFERRER_TYPE_AIB_LOCKFILE" \
      || fail "failed to attach container lockfile"
    if aib_lock_has_rpms "$AIB_LOCKFILE"; then
      [ -s "$WORKSPACE_PATH/hermeto-rpm-bom.json" ] \
        || fail "Hermeto RPM SBOM is missing for locked RPM inputs"
      oras attach --disable-path-validation "${attach_args[@]}" \
        --artifact-type "$OCI_REFERRER_TYPE_HERMETO_RPM_SBOM" \
        "${CONTAINER_PUSH}@${pushed_digest}" \
        "$WORKSPACE_PATH/hermeto-rpm-bom.json:$OCI_REFERRER_TYPE_HERMETO_RPM_SBOM" \
        || fail "failed to attach Hermeto RPM SBOM"
    fi
  fi
  write_result IMAGE_URL "$CONTAINER_PUSH"
  write_result IMAGE_DIGEST "$pushed_digest"
  result_path="$WORKSPACE_PATH/.chains/container"
  mkdir -p "$result_path"
  printf '%s' "$CONTAINER_PUSH" > "$result_path/url"
  printf '%s' "$pushed_digest" > "$result_path/digest"
}

wait_for_container_push
write_container_results

package_reproducible_inputs() {
  [ "$REPRODUCIBLE" = "true" ] || return 0

  local sources_dir="$BUILD_DIR/osbuild_store/sources"
  local sources_archive="$WORKSPACE_PATH/build-sources.tar.gz"
  if [ -d "$sources_dir" ]; then
    local -a source_inputs=(-C "$BUILD_DIR/osbuild_store" sources)
    if [ -f "$BUILD_DIR/osbuild_store/hermeto-rpm-bom.json" ]; then
      source_inputs+=(-C "$BUILD_DIR/osbuild_store" hermeto-rpm-bom.json)
    fi
    if [ -f "$WORKSPACE_PATH/.caib-source/source.json" ]; then
      source_inputs+=(-C "$WORKSPACE_PATH" .caib-source/source.json)
    fi
    tar -czf "$sources_archive" "${source_inputs[@]}"
    echo "Sources archive: $(du -sh "$sources_archive" | cut -f1)"
  else
    echo "WARNING: no osbuild sources found at $sources_dir"
  fi
  cp "$MANIFEST_FILE" "$WORKSPACE_PATH/aib-manifest.yml"
}

package_reproducible_inputs
publish_seed
emit_progress "Finalizing build" "$PROGRESS_TOTAL" "$PROGRESS_TOTAL"

BUILD_END_TIME=$(date +%s)
log_elapsed "Post-build phase" "$AIB_END_TIME" "$BUILD_END_TIME"
log_elapsed "Total build-image step" "$BUILD_START_TIME" "$BUILD_END_TIME"

stop_workspace_sampler
NETWORK_RX_END=$(network_rx_bytes /proc/net)
DOWNLOADED_BYTES=""
if [[ "$NETWORK_RX_START" =~ ^[0-9]+$ && "$NETWORK_RX_END" =~ ^[0-9]+$ ]] && [ "$NETWORK_RX_END" -ge "$NETWORK_RX_START" ]; then
  DOWNLOADED_BYTES=$((NETWORK_RX_END - NETWORK_RX_START))
fi

BUILD_TIMING=$(build_timing_json \
  "$((AIB_INVOKE_TIME - BUILD_START_TIME))" \
  "$((AIB_END_TIME - AIB_INVOKE_TIME))" \
  "$((BUILD_END_TIME - AIB_END_TIME))" \
  "$((BUILD_END_TIME - BUILD_START_TIME))" \
  "$(artifact_bytes)" \
  "$DOWNLOADED_BYTES" \
  "$(workspace_peak_bytes)" \
  "$SEED_OUTCOME" \
  "$SEED_PUBLICATION")
echo "Build timing and cost: $BUILD_TIMING"
write_result build-timing "$BUILD_TIMING"
