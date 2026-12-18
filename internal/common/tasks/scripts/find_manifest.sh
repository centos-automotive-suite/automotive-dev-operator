#!/bin/sh
set -e

GIT_MANIFEST_PATH="$(workspaces.manifest-config-workspace.path)/git-manifest-path"
if [ -f "$GIT_MANIFEST_PATH" ]; then
  manifest_path=$(cat "$GIT_MANIFEST_PATH")
  repository="$(workspaces.shared-workspace.path)/.caib-source/repository"
  mkdir -p /manifest-work
  ln -s "$repository" /manifest-work/source
  workspace_manifest="/manifest-work/source/$manifest_path"
  if [ ! -f "$workspace_manifest" ]; then
    echo "Git manifest not found: $manifest_path" >&2
    exit 1
  fi
else
  echo "looking for manifest file..."

  echo "listing contents of manifest config workspace:"
  ls -la "$(workspaces.manifest-config-workspace.path)"

  MANIFEST_FILE=$(find "$(workspaces.manifest-config-workspace.path)" \( -name '*.mpp.yml' -o -name '*.aib.yml' \) -type f | head -n 1)

  if [ -z "$MANIFEST_FILE" ]; then
    echo "No manifest file found in the ConfigMap"
    exit 1
  fi

  echo "found manifest file at $MANIFEST_FILE"

  manifest_basename=$(basename "$MANIFEST_FILE")
  workspace_manifest="/manifest-work/$manifest_basename"

  cp "$MANIFEST_FILE" "$workspace_manifest"
  echo "created working copy of manifest at $workspace_manifest"

  # Copy uploaded files from shared workspace to manifest-work so they're accessible to AIB build container
  SHARED_WS="$(workspaces.shared-workspace.path)"
  if [ -d "$SHARED_WS" ] && [ "$(ls -A "$SHARED_WS" 2>/dev/null)" ]; then
    echo "Copying uploaded files from $SHARED_WS to /manifest-work/"
    for item in "$SHARED_WS"/*; do
      base="$(basename "$item")"
      # Skip PVC-backed scratch subPaths (names match pvcScratchRedirects in tasks.go),
      # and known build artifacts from previous runs
      case "$base" in
        scratch-build|scratch-output|scratch-run|aib-manifest.yml|aib.lock|image.json|disk.img|*-parts) continue ;;
      esac
      cp -rv "$item" /manifest-work/ 2>/dev/null || true
    done
    echo "Files copied to /manifest-work/:"
    find /manifest-work -type f | head -20
  fi

fi

# AIB resolves relative add_files paths against the manifest's directory,
# where the Git checkout or the uploaded files are staged.
echo "using manifest $workspace_manifest:"
cat "$workspace_manifest"

mkdir -p /tekton/results
printf '%s' "$workspace_manifest" > /tekton/results/manifest-file-path
