#!/bin/bash
# shellcheck shell=bash
# NOTE: common.sh, the OCI constants and artifact_helpers.sh are prepended
# to this script at embed time.

set -euo pipefail

# S3_BUCKET, S3_PREFIX, S3_ENDPOINT, S3_REGION, S3_INSECURE, and
# ARTIFACT_FILE are passed via step env vars (set in the Tekton Task
# definition) to avoid shell-injection from unvalidated param strings.
ARTIFACT_FILE="$(echo -n "$ARTIFACT_FILE" | tr -d '\n\r')"
PARTS_DIR="${ARTIFACT_FILE}-parts"

cd /workspace/shared || exit

echo "=== S3 Push Configuration ==="
echo "  Bucket:   $S3_BUCKET"
echo "  Prefix:   $S3_PREFIX"
echo "  Region:   $S3_REGION"
echo "  Endpoint: ${S3_ENDPOINT:-<default>}"
echo "  Artifact: $ARTIFACT_FILE"
echo "============================"

# Install AWS CLI if not present
if ! command -v aws >/dev/null 2>&1; then
  echo "Installing AWS CLI..."

  # Detect architecture
  case "$(uname -m)" in
    x86_64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)
      echo "ERROR: Unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac

  AWS_CLI_URL="https://awscli.amazonaws.com/awscli-exe-linux-${ARCH}.zip"

  # Download AWS CLI zip
  curl -sL "$AWS_CLI_URL" -o "awscliv2.zip"

  # If unzip not available, use Python's zipfile module
  if ! command -v unzip >/dev/null 2>&1; then
    echo "Using Python to extract AWS CLI..."
    python3 -c "import zipfile; zipfile.ZipFile('awscliv2.zip').extractall()"
  else
    unzip -q awscliv2.zip
  fi

  # Ensure install script and binaries are executable
  chmod +x ./aws/install
  chmod -R +x ./aws/dist/ 2>/dev/null || true

  # Install AWS CLI to a location we can write to
  if [ -w /usr/local/bin ] && [ -w /usr/local ]; then
    # If we have write access, install normally
    ./aws/install --bin-dir /usr/local/bin --install-dir /usr/local/aws-cli
  else
    # Otherwise install to home directory and add to PATH
    mkdir -p "$HOME/.local/bin" "$HOME/.local/aws-cli"
    ./aws/install --bin-dir "$HOME/.local/bin" --install-dir "$HOME/.local/aws-cli" --update
    export PATH="$HOME/.local/bin:$PATH"
    # Ensure installed binaries are executable
    chmod +x "$HOME/.local/bin/aws" 2>/dev/null || true
    chmod -R +x "$HOME/.local/aws-cli/" 2>/dev/null || true
  fi

  rm -rf aws awscliv2.zip

  # Verify installation
  if ! command -v aws >/dev/null 2>&1; then
    echo "ERROR: AWS CLI installation failed" >&2
    exit 1
  fi

  echo "AWS CLI installed successfully: $(aws --version)"
fi

# Configure AWS credentials from mounted secret
if [ -d /workspace/s3-auth ]; then
  if [ -f /workspace/s3-auth/access-key-id ]; then
    AWS_ACCESS_KEY_ID=$(cat /workspace/s3-auth/access-key-id)
    export AWS_ACCESS_KEY_ID
    echo "Loaded AWS_ACCESS_KEY_ID from secret"
  fi
  if [ -f /workspace/s3-auth/secret-access-key ]; then
    AWS_SECRET_ACCESS_KEY=$(cat /workspace/s3-auth/secret-access-key)
    export AWS_SECRET_ACCESS_KEY
    echo "Loaded AWS_SECRET_ACCESS_KEY from secret"
  fi
else
  echo "No S3 credentials workspace mounted, using instance IAM role or environment variables"
fi

# Validate credentials are available
if [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; then
  echo "WARNING: No AWS credentials found. This may fail if IAM roles are not configured, check both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY."
fi

# Set AWS region
export AWS_DEFAULT_REGION="$S3_REGION"

# Trust custom CA certificates if mounted
CA_BUNDLE_DIR="/etc/pki/ca-trust/custom"
if [ -d "$CA_BUNDLE_DIR" ] && [ -n "$(ls -A "$CA_BUNDLE_DIR" 2>/dev/null)" ]; then
  # Concatenate all CA certs into a single bundle for the AWS CLI
  CA_BUNDLE="/tmp/ca-bundle.crt"
  cat "$CA_BUNDLE_DIR"/* > "$CA_BUNDLE" 2>/dev/null || true
  if [ -s "$CA_BUNDLE" ]; then
    export AWS_CA_BUNDLE="$CA_BUNDLE"
    echo "Loaded custom CA bundle from $CA_BUNDLE_DIR"
  fi
fi

# Build AWS CLI arguments
AWS_ARGS=()
if [ -n "$S3_ENDPOINT" ]; then
  AWS_ARGS+=(--endpoint-url "$S3_ENDPOINT")
  echo "Using custom S3 endpoint: $S3_ENDPOINT"
fi
if [ "$S3_INSECURE" = "true" ]; then
  AWS_ARGS+=(--no-verify-ssl)
  echo "WARNING: TLS certificate verification disabled"
fi

# Test S3 connectivity
echo "Testing S3 connectivity..."
if ! aws s3 ls "${AWS_ARGS[@]}" "s3://${S3_BUCKET}/" >/dev/null 2>&1; then
  echo "WARNING: Cannot list S3 bucket. Attempting upload anyway..."
fi

# Build an S3 key from prefix and filename, avoiding double slashes
s3_key() {
  if [ -n "$S3_PREFIX" ]; then
    echo "${S3_PREFIX%/}/${1}"
  else
    echo "${1}"
  fi
}

# Sidecars and metadata live outside the shared workspace, whose files are
# served as build artifacts.
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

# s3_put FILE KEY CONTENT_TYPE [METADATA_JSON_FILE]
s3_put() {
  local args=(--region "$S3_REGION" --storage-class STANDARD --content-type "$3")
  if [ -n "${4:-}" ]; then
    args+=(--metadata "$(cat "$4")")
  fi
  aws s3 cp "${AWS_ARGS[@]}" "${args[@]}" "$1" "s3://${S3_BUCKET}/${2}"
}

# Object tags need s3:PutObjectTagging, which a write-only policy may lack:
# warn once and keep uploading untagged instead of failing the build.
TAGS_FILE="${WORK_DIR}/tags.json"
TAGGING=true
s3_tag() {
  [ "$TAGGING" = true ] || return 0
  if ! aws s3api put-object-tagging "${AWS_ARGS[@]}" --region "$S3_REGION" \
      --bucket "$S3_BUCKET" --key "$1" --tagging "file://${TAGS_FILE}" >/dev/null; then
    echo "WARNING: could not tag s3://${S3_BUCKET}/$1 (needs s3:PutObjectTagging); uploading without object tags" >&2
    TAGGING=false
  fi
}

# Decide once whether the build produced separate partition files.
MULTI_PART=false
if [ -d "$PARTS_DIR" ] && [ -n "$(ls -A "$PARTS_DIR" 2>/dev/null)" ]; then
  MULTI_PART=true
fi

UPLOADS=()
TAR_PARTS=""
if [ "$MULTI_PART" = true ]; then
  echo "Pushing multi-part artifact to S3..."
  for part_file in "$PARTS_DIR"/*; do
    # Skip .size sidecar files and manifests
    case "$part_file" in
      *.size|*/aib-manifest.yml) continue ;;
    esac
    if [ -f "$part_file" ]; then
      UPLOADS+=("/workspace/shared/${part_file}")
    fi
  done
  if [ "${#UPLOADS[@]}" -eq 0 ]; then
    echo "ERROR: No partition files found in ${PARTS_DIR}" >&2
    exit 1
  fi
else
  # Use absolute path to ensure we find the file
  ARTIFACT_PATH="/workspace/shared/${ARTIFACT_FILE}"
  echo "Looking for artifact: ${ARTIFACT_PATH}"
  ls -la "${ARTIFACT_PATH}" || ls -la /workspace/shared/
  UPLOADS=("$ARTIFACT_PATH")
  case "$ARTIFACT_FILE" in
    *.tar|*.tar.*)
      TAR_PARTS=$(tar -tf "$ARTIFACT_PATH" 2>/dev/null | grep -v '/$' | xargs -I{} basename {} | sort | tr '\n' ',' | sed 's/,$//') || TAR_PARTS=""
      ;;
  esac
fi

# Inventory: one tab-separated row per object, read by the metadata generator.
INVENTORY="${WORK_DIR}/inventory.tsv"
: > "$INVENTORY"
for file in "${UPLOADS[@]}"; do
  name=$(basename "$file")
  partition=""
  if [ "$MULTI_PART" = true ]; then
    partition=$(remap_partition_for_target "$(get_partition_name "$name")" "${TARGET:-}")
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$name" "$(s3_key "$name")" "$(sha256sum "$file" | cut -d' ' -f1)" "$(stat -c %s "$file")" \
    "$(get_media_type "$name")" "$partition" "$(get_decompressed_size "$file")" >> "$INVENTORY"
done

METADATA_KEY=$(s3_key "${ARTIFACT_FILE}.metadata.json")
METADATA_FILE="${WORK_DIR}/metadata.json"

# Generate the metadata document (the S3 counterpart of the OCI manifest: same
# annotation keys, plus one entry per object), the x-amz-meta-* headers for
# each object, and the object tags. Inputs come from the environment so
# free-form values never pass through the shell.
MULTI_PART="$MULTI_PART" TAR_PARTS="$TAR_PARTS" METADATA_KEY="$METADATA_KEY" \
ARTIFACT_TYPE="$(get_artifact_type "$(basename "${UPLOADS[0]}")")" \
DEFAULT_PARTITIONS="$(get_default_partitions "${TARGET:-}")" \
python3 - "$WORK_DIR" "$INVENTORY" <<'PYEOF'
import datetime, json, os, re, sys

work, inventory = sys.argv[1:3]
e = os.environ
def env(name):
    return e.get(name, "").strip()

created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
rows = [line.rstrip("\n").split("\t") for line in open(inventory) if line.strip()]
multi = env("MULTI_PART") == "true"

# Manifest annotations: same keys and values as the OCI push, plus build
# provenance the OCI push does not record.
ann = {
    e["OCI_ANN_DISTRO"]: env("DISTRO"),
    e["OCI_ANN_TARGET"]: env("TARGET"),
    e["OCI_ANN_ARCH"]:   env("ARCH"),
}
optional = [
    ("MULTI_LAYER", "true" if multi else ""),
    ("PARTS", ",".join(r[0] for r in rows) if multi else env("TAR_PARTS")),
    ("DEFAULT_PARTITIONS", env("DEFAULT_PARTITIONS")),
    ("BUILDER_IMAGE", env("BUILDER_IMAGE")),
    ("AIB_VERSION", env("AIB_VERSION")),
    ("AUTOMOTIVE_IMAGE_BUILDER", env("AIB_IMAGE")),
    ("AIB_COMMAND", env("AIB_COMMAND")),
    ("TASK_BUNDLE_REF", env("TASK_BUNDLE_REF")),
    ("CUSTOM_DEFINES", env("CUSTOM_DEFINES")),
    ("AIB_EXTRA_ARGS", env("AIB_EXTRA_ARGS")),
    ("EXPORT_FORMAT", env("EXPORT_FORMAT")),
    ("BUILD_MODE", env("BUILD_MODE")),
    ("SECURE_BUILD", env("SECURE_BUILD")),
    ("REPRODUCIBLE", env("REPRODUCIBLE")),
    ("ARTIFACT_INTEGRITY_DIGEST", env("ARTIFACT_INTEGRITY_DIGEST")),
    ("OPERATOR_VERSION", env("OPERATOR_VERSION")),
    ("IMAGEBUILD_NAME", env("IMAGEBUILD_NAME")),
    ("IMAGEBUILD_NAMESPACE", env("IMAGEBUILD_NAMESPACE")),
    ("PIPELINERUN_NAME", env("PIPELINERUN_NAME")),
    ("CREATED", created),
]
for var, value in optional:
    if value:
        ann[e["OCI_ANN_" + var]] = value
source_path = "/workspace/shared/.caib-source/source.json"
if os.path.isfile(source_path):
    with open(source_path) as f:
        source = json.load(f)
    ann[e["OCI_ANN_SOURCE"]] = source["url"]
    ann[e["OCI_ANN_REVISION"]] = source["commit"]

artifacts = []
for name, key, sha, size, media, partition, dsize in rows:
    layer = {e["OCI_LAYER_ANN_ORG_OPENCONTAINERS_IMAGE_TITLE"]: name}
    if partition:
        layer[e["OCI_LAYER_ANN_PARTITION"]] = partition
    if dsize:
        layer[e["OCI_LAYER_ANN_DECOMPRESSED_SIZE"]] = dsize
    artifacts.append({
        "key": key, "filename": name, "mediaType": media,
        "digest": "sha256:" + sha, "size": int(size), "annotations": layer,
    })

doc = {
    "schemaVersion": 1,
    "mediaType": "application/vnd.automotive.s3.metadata.v1+json",
    "artifactType": env("ARTIFACT_TYPE"),
    "created": created,
    "annotations": ann,
    "artifacts": artifacts,
    "storage": {k: v for k, v in {
        "bucket": env("S3_BUCKET"), "prefix": env("S3_PREFIX"),
        "endpoint": env("S3_ENDPOINT"), "region": env("S3_REGION"),
    }.items() if v},
}
with open(os.path.join(work, "metadata.json"), "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")

# x-amz-meta-* headers: S3 caps user metadata at 2 KB per object, so only
# short single-line fields go here, in priority order; the document above
# holds everything. Header values must be printable ASCII.
prefix = e["OCI_ANNOTATION_PREFIX"]
def short(var):
    return ann.get(e["OCI_ANN_" + var], "")
HEADER_FIELDS = [
    "DISTRO", "TARGET", "ARCH", "EXPORT_FORMAT", "BUILD_MODE", "AIB_VERSION",
    "OPERATOR_VERSION", "IMAGEBUILD_NAME", "IMAGEBUILD_NAMESPACE", "PIPELINERUN_NAME",
    "CREATED", "SOURCE", "REVISION", "SECURE_BUILD", "REPRODUCIBLE", "BUILDER_IMAGE",
    "AUTOMOTIVE_IMAGE_BUILDER", "TASK_BUNDLE_REF", "ARTIFACT_INTEGRITY_DIGEST",
]
def header_name(var):
    key = e["OCI_ANN_" + var]
    return key[len(prefix):] if key.startswith(prefix) else key.rsplit(".", 1)[-1]
def headers(first):
    out, used = {}, 0
    for name, value in first + [(header_name(v), short(v)) for v in HEADER_FIELDS]:
        value = re.sub(r"[^\x20-\x7e]", "", str(value)).strip()
        cost = len(name) + len(value)
        if value and used + cost <= 2000:
            out[name] = value
            used += cost
    return out
common = [("metadata-key", env("METADATA_KEY"))]
for i, a in enumerate(artifacts):
    layer = a["annotations"]
    first = [
        ("sha256", a["digest"][len("sha256:"):]),
        ("media-type", a["mediaType"]),
        ("partition", layer.get(e["OCI_LAYER_ANN_PARTITION"], "")),
        ("decompressed-size", layer.get(e["OCI_LAYER_ANN_DECOMPRESSED_SIZE"], "")),
    ] + common
    with open(os.path.join(work, "meta-%d.json" % i), "w") as f:
        json.dump(headers(first), f)
with open(os.path.join(work, "meta-doc.json"), "w") as f:
    json.dump(headers(common), f)

# Object tags (at most 10; values up to 256 of a restricted character set)
# make objects filterable by S3 lifecycle rules and inventory reports.
TAG_FIELDS = ["DISTRO", "TARGET", "ARCH", "EXPORT_FORMAT", "BUILD_MODE",
              "AIB_VERSION", "OPERATOR_VERSION", "IMAGEBUILD_NAME", "IMAGEBUILD_NAMESPACE"]
tags = []
for var in TAG_FIELDS:
    value = re.sub(r"[^\w\s+\-=.:/@]", "_", short(var))[:256]
    if value:
        tags.append({"Key": header_name(var), "Value": value})
with open(os.path.join(work, "tags.json"), "w") as f:
    json.dump({"TagSet": tags}, f)
PYEOF

if ! grep -q '"Key"' "$TAGS_FILE"; then
  TAGGING=false
fi

emit_progress "Pushing to S3" 0 1

# upload_object uploads a file with its metadata headers and tags, then a
# sha256sum-format sidecar named <key>.sha256 so consumers can verify a
# download with "sha256sum -c".
upload_object() {
  local file="$1" key="$2" media_type="$3" meta="$4"
  local name sidecar
  name=$(basename "$file")
  sidecar="${WORK_DIR}/${name}.sha256"
  (cd "$(dirname "$file")" && sha256sum "$name") > "$sidecar"

  echo "Uploading ${name} ($(stat -c %s "$file") bytes, ${media_type}) to s3://${S3_BUCKET}/${key}"
  if ! s3_put "$file" "$key" "$media_type" "$meta" || ! s3_put "$sidecar" "${key}.sha256" "text/plain"; then
    echo "  ✗ Upload failed" >&2
    exit 1
  fi
  s3_tag "$key"
  s3_tag "${key}.sha256"
  echo "  ✓ Uploaded ${name} and its checksum"
}

i=0
while IFS=$'\t' read -r name key _sha _size media_type _partition _dsize; do
  dir="/workspace/shared"
  [ "$MULTI_PART" = true ] && dir="/workspace/shared/${PARTS_DIR}"
  upload_object "${dir}/${name}" "$key" "$media_type" "${WORK_DIR}/meta-${i}.json"
  i=$((i + 1))
done < "$INVENTORY"
echo "Uploaded ${i} artifact file(s)"

# The metadata document goes last, so its presence means the push completed.
echo "Uploading build metadata to s3://${S3_BUCKET}/${METADATA_KEY}"
if ! s3_put "$METADATA_FILE" "$METADATA_KEY" "application/vnd.automotive.s3.metadata.v1+json" "${WORK_DIR}/meta-doc.json"; then
  echo "  ✗ Metadata upload failed" >&2
  exit 1
fi
s3_tag "$METADATA_KEY"
METADATA_DIGEST="sha256:$(sha256sum "$METADATA_FILE" | cut -d' ' -f1)"

emit_progress "Pushing to S3" 1 1

# Write Tekton results
if [ "$MULTI_PART" = true ]; then
  S3_URL="s3://${S3_BUCKET}/$(s3_key "")"
else
  S3_URL="s3://${S3_BUCKET}/$(s3_key "$ARTIFACT_FILE")"
fi
echo -n "$S3_URL" > /tekton/results/S3_URL
echo -n "s3://${S3_BUCKET}/${METADATA_KEY}" > /tekton/results/S3_METADATA_URL
echo -n "$METADATA_DIGEST" > /tekton/results/S3_METADATA_DIGEST

echo ""
echo "=== S3 Push Complete ==="
echo "Artifact URL: $S3_URL"
echo "Metadata:     s3://${S3_BUCKET}/${METADATA_KEY} (${METADATA_DIGEST})"
echo "========================"
