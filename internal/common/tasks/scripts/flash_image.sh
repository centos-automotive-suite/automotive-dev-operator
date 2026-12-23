# shellcheck shell=bash
# NOTE: common.sh is prepended to this script at embed time.
set -uo pipefail

EXPORTER_SELECTOR="${EXPORTER_SELECTOR:-}"
EXPORTER_NAME="${EXPORTER_NAME:-}"

if [[ -z "${EXPORTER_SELECTOR}" && -z "${EXPORTER_NAME}" ]]; then
    echo "ERROR: one of EXPORTER_SELECTOR or EXPORTER_NAME is required"
    exit 1
fi

emit_progress "Flashing device" 0 1

echo "=== Jumpstarter Flash Operation ==="
echo "Image: ${IMAGE_REF}"
echo "Exporter Selector: ${EXPORTER_SELECTOR}"
if [[ -n "${EXPORTER_NAME}" ]]; then
    echo "Exporter Name: ${EXPORTER_NAME}"
fi

export JMP_CLIENT_CONFIG="${JMP_CLIENT_CONFIG:-/workspace/jumpstarter-client/client.yaml}"

if [[ ! -f "${JMP_CLIENT_CONFIG}" ]]; then
    echo "ERROR: Jumpstarter client config not found at ${JMP_CLIENT_CONFIG}"
    exit 1
fi

# Jumpstarter saves refreshed credentials under <config home>/clients/<alias>.yaml.
export JMP_CLIENT_CONFIG_HOME=/tmp
mkdir -p "${JMP_CLIENT_CONFIG_HOME}/clients"
cp "${JMP_CLIENT_CONFIG}" "${JMP_CLIENT_CONFIG_HOME}/clients/client.yaml"
export JMP_CLIENT_CONFIG="${JMP_CLIENT_CONFIG_HOME}/clients/client.yaml"

echo "Using client config: ${JMP_CLIENT_CONFIG}"

echo "refreshing jumpstarter token"
if ! timeout 30 jmp login --nointeractive --client-config "${JMP_CLIENT_CONFIG}" 2>&1; then
    echo "WARNING: jmp login failed, continuing with existing credentials"
fi

FLASH_CMD="${FLASH_CMD:-}"
if [[ -z "${FLASH_CMD}" ]]; then
    FLASH_CMD='j storage flash oci://{image_uri}'
fi
FLASH_CMD=$(echo "${FLASH_CMD}" | sed "s|{image_uri}|${IMAGE_REF}|g")


LEASE_DURATION="${LEASE_DURATION:-03:00:00}"
EXISTING_LEASE="${EXISTING_LEASE:-}"
WORKSPACE_LEASE="${WORKSPACE_LEASE:-}"
LEASE_TAGS="${LEASE_TAGS:-}"

TAG_ARGS=()
if [[ -n "${LEASE_TAGS}" ]]; then
    IFS=',' read -ra TAG_PAIRS <<< "${LEASE_TAGS}"
    for pair in "${TAG_PAIRS[@]}"; do
        [[ -z "${pair}" ]] && continue
        TAG_ARGS+=(--tag "${pair}")
    done
fi

echo "Flash command: ${FLASH_CMD}"

# Only a lease this script creates is released when the flash fails.
CREATED_LEASE=false
WORKSPACE_LEASE_REPLACED=false
LEASE_NAME=""

if [[ -n "${EXISTING_LEASE}" ]]; then
    echo "Using existing lease: ${EXISTING_LEASE}"
    LEASE_NAME="${EXISTING_LEASE}"
elif [[ -n "${WORKSPACE_LEASE}" ]]; then
    # The workspace lease fits when it holds, or waits for, a board for the
    # target. jmp lists only the active leases this client can use, so a lease
    # that is not listed has ended. Lists are read as JSON because jmp folds
    # -o name output at 80 columns.
    if ! WORKSPACE_LEASE_STATE=$(jmp get leases --client-config "${JMP_CLIENT_CONFIG}" -o json | python3 -c 'import json, sys
lease = next((lease for lease in json.load(sys.stdin)["leases"] if lease["name"] == sys.argv[1]), None)
if lease is None:
    print("ended")
elif lease["exporter"] or lease["exporter_name"]:
    print("board", lease["exporter"] or lease["exporter_name"])
else:
    print("waiting")' "${WORKSPACE_LEASE}"); then
        echo "ERROR: Failed to look up workspace lease ${WORKSPACE_LEASE}"
        exit 1
    fi
    case "${WORKSPACE_LEASE_STATE}" in
        ended)
            echo "Workspace lease ${WORKSPACE_LEASE} has ended"
            ;;
        board\ *)
            # The board the lease holds, or the one it asked for by name. The
            # lease's selector is not consulted: a board may have been
            # relabelled since the lease got it.
            LEASED_EXPORTER="${WORKSPACE_LEASE_STATE#board }"
            # Reusing a lease skips jmp create lease, so check both
            # constraints here: the named exporter, and the selector.
            LEASE_FITS=true
            WANTED="${EXPORTER_NAME:-${EXPORTER_SELECTOR}}"
            if [[ -n "${EXPORTER_NAME}" && "${LEASED_EXPORTER}" != "${EXPORTER_NAME}" ]]; then
                LEASE_FITS=false
            fi
            if [[ "${LEASE_FITS}" == true && -n "${EXPORTER_SELECTOR}" ]]; then
                if ! TARGET_EXPORTERS=$(jmp get exporters --client-config "${JMP_CLIENT_CONFIG}" -l "${EXPORTER_SELECTOR}" -o json | python3 -c 'import json, sys
for exporter in json.load(sys.stdin)["exporters"]:
    print(exporter["name"])'); then
                    echo "ERROR: Failed to list the exporters matching ${EXPORTER_SELECTOR}"
                    exit 1
                fi
                if ! grep -qxF "${LEASED_EXPORTER}" <<< "${TARGET_EXPORTERS}"; then
                    LEASE_FITS=false
                fi
            fi
            if [[ "${LEASE_FITS}" == true ]]; then
                echo "Reusing workspace lease: ${WORKSPACE_LEASE}"
                LEASE_NAME="${WORKSPACE_LEASE}"
            else
                if [[ -n "${EXPORTER_NAME}" && -n "${EXPORTER_SELECTOR}" ]]; then
                    WANTED="${EXPORTER_NAME} (${EXPORTER_SELECTOR})"
                fi
                WORKSPACE_LEASE_REPLACED=true
                echo "Workspace lease ${WORKSPACE_LEASE} was not reused because its board ${LEASED_EXPORTER} does not match ${WANTED}"
            fi
            ;;
        waiting)
            if [[ -n "${EXPORTER_NAME}" ]]; then
                # The lease waits for a selector, not for a device, so nothing
                # shows that it will get the named exporter.
                WORKSPACE_LEASE_REPLACED=true
                echo "Workspace lease ${WORKSPACE_LEASE} was not reused because it does not wait for exporter ${EXPORTER_NAME}"
            else
                # A waiting lease's selector is matched against the boards' labels
                # when it gets one, so the lease fits when its selector requires
                # the target's labels, which is what jmp get leases -l lists.
                if ! WAITS_FOR_TARGET=$(jmp get leases --client-config "${JMP_CLIENT_CONFIG}" -l "${EXPORTER_SELECTOR}" -o json | python3 -c 'import json, sys
print(any(lease["name"] == sys.argv[1] for lease in json.load(sys.stdin)["leases"]))' "${WORKSPACE_LEASE}"); then
                    echo "ERROR: Failed to list the leases for ${EXPORTER_SELECTOR}"
                    exit 1
                fi
                if [[ "${WAITS_FOR_TARGET}" == True ]]; then
                    echo "Reusing workspace lease: ${WORKSPACE_LEASE}, which is still waiting for a board"
                    LEASE_NAME="${WORKSPACE_LEASE}"
                else
                    WORKSPACE_LEASE_REPLACED=true
                    echo "Workspace lease ${WORKSPACE_LEASE} was not reused because the board it is waiting for may not match ${EXPORTER_SELECTOR}"
                fi
            fi
            ;;
    esac
fi

if [[ -z "${LEASE_NAME}" ]]; then
    echo "Lease duration: ${LEASE_DURATION}"
    if [[ -n "${LEASE_TAGS}" ]]; then
        echo "Lease tags: ${LEASE_TAGS}"
    fi
    # jmp create lease returns the lease name; the controller then marks the
    # lease unsatisfiable when the exporter does not match the selector, and
    # jmp shell fails on it.
    CREATE_ARGS=(--client-config "${JMP_CLIENT_CONFIG}")
    echo ""
    if [[ -n "${EXPORTER_SELECTOR}" ]]; then
        CREATE_ARGS+=(-l "${EXPORTER_SELECTOR}")
        echo "Creating lease on exporter matching: ${EXPORTER_SELECTOR}"
    fi
    if [[ -n "${EXPORTER_NAME}" ]]; then
        CREATE_ARGS+=(-n "${EXPORTER_NAME}")
        echo "Creating lease on exporter: ${EXPORTER_NAME}"
    fi
    echo "Running: jmp create lease ${CREATE_ARGS[*]} --duration ${LEASE_DURATION} ${TAG_ARGS[*]} -o name"

    LEASE_NAME=$(jmp create lease "${CREATE_ARGS[@]}" --duration "${LEASE_DURATION}" "${TAG_ARGS[@]}" -o name)

    if [[ -z "${LEASE_NAME}" ]]; then
        echo "ERROR: Failed to create lease"
        exit 1
    fi
    CREATED_LEASE=true

    echo ""
    echo "Lease acquired: ${LEASE_NAME}"
    echo "Duration: ${LEASE_DURATION}"
fi
echo ""

# Write lease ID to Tekton result
if [[ -n "${RESULTS_LEASE_ID_PATH:-}" ]]; then
    echo -n "${LEASE_NAME}" > "${RESULTS_LEASE_ID_PATH}"
fi

FLASH_SUCCESS=false

cleanup() {
    if [[ "${FLASH_SUCCESS}" != "true" ]] && [[ "${CREATED_LEASE}" == "true" ]]; then
        echo ""
        echo "Releasing lease ${LEASE_NAME} due to failure..."
        if jmp delete leases --client-config "${JMP_CLIENT_CONFIG}" "${LEASE_NAME}"; then
            # Tekton reads results after the step exits, so the build no longer
            # reports a lease it does not hold.
            if [[ -n "${RESULTS_LEASE_ID_PATH:-}" ]]; then
                : > "${RESULTS_LEASE_ID_PATH}"
            fi
        else
            echo "WARNING: failed to release lease ${LEASE_NAME}; it is still held"
        fi
    fi
}
trap cleanup EXIT

echo "Starting flash operation..."
echo "Executing: ${FLASH_CMD}"

# Read OCI credentials from mounted secret workspace if available
OCI_USERNAME=""
OCI_PASSWORD=""
FLASH_OCI_AUTH_PATH="${FLASH_OCI_AUTH_PATH:-/workspace/flash-oci-auth}"
if [ -f "${FLASH_OCI_AUTH_PATH}/username" ] && [ -f "${FLASH_OCI_AUTH_PATH}/password" ]; then
    OCI_USERNAME=$(cat "${FLASH_OCI_AUTH_PATH}/username")
    OCI_PASSWORD=$(cat "${FLASH_OCI_AUTH_PATH}/password")
fi

# Build jmp shell command with optional OCI credentials written to file on exporter
JMP_SHELL_ARGS="--client-config ${JMP_CLIENT_CONFIG} --lease ${LEASE_NAME}"

if [ -n "${OCI_USERNAME}" ] && [ -n "${OCI_PASSWORD}" ]; then
    echo "OCI credentials provided, forwarding to exporter via environment variables"
    # Pass OCI credentials via environment variables that j storage expects
    # shellcheck disable=SC2086
    set +e  # Temporarily disable errexit to capture exit code
    jmp shell ${JMP_SHELL_ARGS} -- env \
        OCI_USERNAME="${OCI_USERNAME}" \
        OCI_PASSWORD="${OCI_PASSWORD}" \
        sh -c "${FLASH_CMD}"
    FLASH_EXIT=$?
    set -e  # Restore errexit
else
    # No credentials, run flash command directly
    # shellcheck disable=SC2086
    set +e  # Temporarily disable errexit to capture exit code
    jmp shell ${JMP_SHELL_ARGS} -- sh -c "${FLASH_CMD}"
    FLASH_EXIT=$?
    set -e  # Restore errexit
fi

if [ ${FLASH_EXIT} -ne 0 ]; then
    echo ""
    echo "ERROR: Flash command failed"
    exit 1
fi

FLASH_SUCCESS=true
if [[ "${WORKSPACE_LEASE_REPLACED}" == true ]]; then
    echo ""
    echo "The flash used a new lease; release the workspace's previous lease with: jmp delete leases ${WORKSPACE_LEASE}"
fi
emit_progress "Flashing device" 1 1
