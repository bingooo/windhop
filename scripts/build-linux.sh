#!/usr/bin/env bash
set -euo pipefail

# Cross-compile and package static Linux musl archives into target/dist/:
#   - windhop-server-linux-{amd64,arm64}.tar.gz
#   - windhop-client-linux-{amd64,arm64}.tar.gz
#
# Usage: bash scripts/build-linux.sh [amd64|arm64|all]

ARCH_FILTER="${1:-all}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/target/dist"
mkdir -p "${DIST_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

case "${ARCH_FILTER}" in
  amd64) TARGETS=("x86_64-unknown-linux-musl:amd64") ;;
  arm64) TARGETS=("aarch64-unknown-linux-musl:arm64") ;;
  all)   TARGETS=("x86_64-unknown-linux-musl:amd64" "aarch64-unknown-linux-musl:arm64") ;;
  *)
    echo "Usage: $0 [amd64|arm64|all]" >&2
    exit 1
    ;;
esac

for entry in "${TARGETS[@]}"; do
  TARGET="${entry%%:*}"
  ARCH="${entry##*:}"

  echo "==> Building windhop-server (${TARGET}) ..."
  (cd "${ROOT_DIR}" && cargo zigbuild --release -p windhop-server --target "${TARGET}")

  echo "==> Building windhop headless client (${TARGET}) ..."
  (cd "${ROOT_DIR}" && cargo zigbuild --release -p windhop-desktop --no-default-features --target "${TARGET}")

  SERVER_BIN="${ROOT_DIR}/target/${TARGET}/release/windhop-server"
  CLIENT_BIN="${ROOT_DIR}/target/${TARGET}/release/windhop"

  # Package server archive
  SERVER_STAGE="$(mktemp -d)"
  cp "${SERVER_BIN}" "${SERVER_STAGE}/windhop-server"
  cp "${ROOT_DIR}/deploy/server.example.toml" "${SERVER_STAGE}/server.example.toml"
  cp "${ROOT_DIR}/deploy/install-server.sh" "${SERVER_STAGE}/install-server.sh"
  chmod +x "${SERVER_STAGE}/windhop-server" "${SERVER_STAGE}/install-server.sh"
  tar -czf "${DIST_DIR}/windhop-server-linux-${ARCH}.tar.gz" -C "${SERVER_STAGE}" .
  rm -rf "${SERVER_STAGE}"

  # Package headless client archive
  CLIENT_STAGE="$(mktemp -d)"
  cp "${CLIENT_BIN}" "${CLIENT_STAGE}/windhop"
  cp "${ROOT_DIR}/deploy/install-linux-client.sh" "${CLIENT_STAGE}/install-linux-client.sh"
  chmod +x "${CLIENT_STAGE}/windhop" "${CLIENT_STAGE}/install-linux-client.sh"
  tar -czf "${DIST_DIR}/windhop-client-linux-${ARCH}.tar.gz" -C "${CLIENT_STAGE}" .
  rm -rf "${CLIENT_STAGE}"
done

echo ""
echo "Packaged Linux archives in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"/windhop-*-linux-*.tar.gz
