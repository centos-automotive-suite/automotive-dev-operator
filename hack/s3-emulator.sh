#!/bin/bash
# Run the AWS Emulator (https://github.com/aws/aws-emulator) as a local S3
# endpoint for tests that exercise push_artifact_s3.sh with the real AWS CLI.
#
# Usage:
#   hack/s3-emulator.sh install   # install the signed package (needs sudo)
#   hack/s3-emulator.sh start     # start in the background and wait until healthy
#   hack/s3-emulator.sh stop      # stop the background emulator
#
# After start, run the tests with:
#   S3_EMULATOR_ENDPOINT=https://127.0.0.1:9297 go test ./internal/common/tasks/ -run Emulator
#
# The emulator writes its credentials and CA certificate to
# ~/.aws/emulator/<port>/; the tests read them from there.

set -euo pipefail

PORT="${S3_EMULATOR_PORT:-9297}"
STATE_DIR="${TMPDIR:-/tmp}/aws-emulator-${PORT}"
BASE_URL="https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest"
KEY_URL="https://downloads.aws.com/keys/gpg/current.asc"
KEY_FINGERPRINT="98BCF336A3BE53B734E967C52E5BF49BD940F624"

install_emulator() {
  if command -v aws-emulator >/dev/null 2>&1; then
    echo "aws-emulator already installed: $(aws-emulator -v)"
    return
  fi

  local arch pkg installer
  arch=$(uname -m)
  if command -v apt-get >/dev/null 2>&1; then
    case "$arch" in
      x86_64) pkg="aws-emulator_amd64.deb" ;;
      aarch64) pkg="aws-emulator_arm64.deb" ;;
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
    esac
    installer=(sudo apt-get install -y)
  elif command -v dnf >/dev/null 2>&1; then
    pkg="aws-emulator-${arch}.rpm"
    installer=(sudo dnf install -y)
  else
    echo "need apt-get or dnf to install aws-emulator" >&2
    exit 1
  fi

  local dir
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' RETURN
  curl -fsSLo "$dir/$pkg" "$BASE_URL/$pkg"
  curl -fsSLo "$dir/$pkg.sig" "$BASE_URL/$pkg.sig"
  curl -fsSLo "$dir/key.asc" "$KEY_URL"

  # Verify against a throwaway keyring so the user's keyring is untouched.
  export GNUPGHOME="$dir/gnupg"
  mkdir -m 700 "$GNUPGHOME"
  gpg --batch --quiet --import "$dir/key.asc"
  if ! gpg --batch --with-colons --fingerprint | grep -q "^fpr:::::::::${KEY_FINGERPRINT}:"; then
    echo "AWS publishing key fingerprint mismatch; refusing to install" >&2
    exit 1
  fi
  gpg --batch --quiet --verify "$dir/$pkg.sig" "$dir/$pkg"
  unset GNUPGHOME

  "${installer[@]}" "$dir/$pkg"
  echo "installed $(aws-emulator -v)"
}

start_emulator() {
  if ! command -v aws-emulator >/dev/null 2>&1; then
    echo "aws-emulator not installed; run: $0 install" >&2
    exit 1
  fi
  mkdir -p "$STATE_DIR"
  if [ -f "$STATE_DIR/pid" ] && kill -0 "$(cat "$STATE_DIR/pid")" 2>/dev/null; then
    echo "aws-emulator already running on port $PORT"
    return
  fi

  aws-emulator -p "$PORT" --telemetry off >"$STATE_DIR/log" 2>&1 &
  echo $! >"$STATE_DIR/pid"

  local ca="$HOME/.aws/emulator/$PORT/ca.pem"
  for _ in $(seq 30); do
    if [ -f "$ca" ] && curl -sf --cacert "$ca" "https://127.0.0.1:$PORT/__admin/health" >/dev/null; then
      echo "aws-emulator ready at https://127.0.0.1:$PORT"
      echo "export S3_EMULATOR_ENDPOINT=https://127.0.0.1:$PORT"
      return
    fi
    if ! kill -0 "$(cat "$STATE_DIR/pid")" 2>/dev/null; then
      break
    fi
    sleep 1
  done
  echo "aws-emulator did not become healthy; log:" >&2
  cat "$STATE_DIR/log" >&2
  exit 1
}

stop_emulator() {
  if [ -f "$STATE_DIR/pid" ]; then
    kill "$(cat "$STATE_DIR/pid")" 2>/dev/null || true
    rm -f "$STATE_DIR/pid"
  fi
}

case "${1:-}" in
  install) install_emulator ;;
  start) start_emulator ;;
  stop) stop_emulator ;;
  *) echo "usage: $0 install|start|stop" >&2; exit 2 ;;
esac
