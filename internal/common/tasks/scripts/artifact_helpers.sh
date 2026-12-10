# shellcheck shell=bash
# Artifact classification shared by the OCI and S3 push scripts.
# NOTE: requires the OCI constants (oci.Spec.ShellVars) to be defined first.

# Get media type based on file format and compression
get_media_type() {
  case "$1" in
    aib.lock) echo "$OCI_REFERRER_TYPE_AIB_LOCKFILE" ;;
    *.tar.gz)         echo "$OCI_MEDIA_LAYER_GZIP" ;;
    *.tar.xz)         echo "$OCI_MEDIA_LAYER_XZ" ;;
    *.tar)            echo "$OCI_MEDIA_LAYER_BASE" ;;

    *.simg.gz)        echo "${OCI_MEDIA_DISK_SIMG}${OCI_COMPRESS_SUFFIX_GZIP}" ;;
    *.simg.xz)        echo "${OCI_MEDIA_DISK_SIMG}${OCI_COMPRESS_SUFFIX_XZ}" ;;
    *.raw.gz|*.img.gz) echo "${OCI_MEDIA_DISK_RAW}${OCI_COMPRESS_SUFFIX_GZIP}" ;;
    *.raw.xz|*.img.xz) echo "${OCI_MEDIA_DISK_RAW}${OCI_COMPRESS_SUFFIX_XZ}" ;;
    *.qcow2.gz)       echo "${OCI_MEDIA_DISK_QCOW2}${OCI_COMPRESS_SUFFIX_GZIP}" ;;
    *.qcow2.xz)       echo "${OCI_MEDIA_DISK_QCOW2}${OCI_COMPRESS_SUFFIX_XZ}" ;;

    *.simg)           echo "$OCI_MEDIA_DISK_SIMG" ;;
    *.raw|*.img)      echo "$OCI_MEDIA_DISK_RAW" ;;
    *.qcow2)          echo "$OCI_MEDIA_DISK_QCOW2" ;;

    *.gz)             echo "$OCI_MEDIA_GZIP" ;;
    *.xz)             echo "$OCI_MEDIA_XZ" ;;

    *)                echo "$OCI_MEDIA_OCTETSTREAM" ;;
  esac
}

get_artifact_type() {
  case "$1" in
    aib.lock) echo "$OCI_REFERRER_TYPE_AIB_LOCKFILE" ;;
    *.simg.gz|*.simg.xz|*.simg) echo "$OCI_MEDIA_DISK_SIMG" ;;
    *.qcow2.gz|*.qcow2.xz|*.qcow2) echo "$OCI_MEDIA_DISK_QCOW2" ;;
    *.raw.gz|*.raw.xz|*.raw|*.img.gz|*.img.xz|*.img) echo "$OCI_MEDIA_DISK_RAW" ;;
    *) echo "$OCI_MEDIA_OCTETSTREAM" ;;
  esac
}

get_partition_name() {
  # Strip base extension (.simg/.raw/.img), optional .tar, and optional compression (.gz/.xz)
  # Examples: boot_a.simg.gz -> boot_a, foo.simg.tar.gz -> foo, system.raw.xz -> system
  basename "$1" | sed -E 's/\.(simg|raw|img)(\.tar)?(\.(gz|xz))?$//'
}

# Remap partition names for specific targets where AIB's logical names
# don't match the physical partition layout on the device.
# Args: $1 = partition name, $2 = target
remap_partition_for_target() {
  part_name="$1"
  target_name="$2"

  # ride4* and ridesx4* targets use system_b for qm_var content
  case "$target_name" in
    ride4*|ridesx4*)
      case "$part_name" in
        qm_var) echo "system_b" ; return ;;
      esac
      ;;
  esac

  echo "$part_name"
}

# Get decompressed file size from sidecar .size file (created by build_image.sh)
# Falls back to empty string if sidecar doesn't exist
get_decompressed_size() {
  file="$1"
  size_file="${file}.size"
  if [ -f "$size_file" ]; then
    cat "$size_file"
  else
    echo ""
  fi
}

# Print the target's default partitions from the target-defaults ConfigMap
# (comma-separated), or nothing when it is not mounted or lists none.
get_default_partitions() {
  config_file="/etc/target-defaults/target-defaults.yaml"
  [ -f "$config_file" ] || return 0
  yq eval ".targets[\"${1}\"].include[]" "$config_file" 2>/dev/null | tr '\n' ',' | sed 's/,$//'
}
