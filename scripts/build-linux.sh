#!/usr/bin/env bash
set -euo pipefail

# Cross-compile static Linux musl binaries (amd64 + arm64) for:
#   1. windhop-server  (QUIC/Brutal + TLS 1.3 1:1 fallback server)
#   2. windhop         (headless Linux client — zero tray/GTK/X11/glibc dependencies)

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/target/release/linux"
mkdir -p "${OUT_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

TARGETS=("x86_64-unknown-linux-musl:amd64" "aarch64-unknown-linux-musl:arm64")

for entry in "${TARGETS[@]}"; do
  TARGET="${entry%%:*}"
  ARCH="${entry##*:}"

  echo "==> Building windhop-server (${TARGET}) ..."
  cargo zigbuild --release -p windhop-server --target "${TARGET}"

  echo "==> Building windhop headless client (${TARGET}, --no-default-features) ..."
  cargo zigbuild --release -p windhop-desktop --no-default-features --target "${TARGET}"

  SERVER_BIN="${ROOT_DIR}/target/${TARGET}/release/windhop-server"
  CLIENT_BIN="${ROOT_DIR}/target/${TARGET}/release/windhop"

  # Package server archive (binary + example config + quick installer)
  SERVER_STAGE="$(mktemp -d)"
  cp "${SERVER_BIN}" "${SERVER_STAGE}/windhop-server"
  cp "${ROOT_DIR}/deploy/server.example.toml" "${SERVER_STAGE}/server.example.toml"
  cp "${ROOT_DIR}/deploy/install-server.sh" "${SERVER_STAGE}/install-server.sh"
  chmod +x "${SERVER_STAGE}/windhop-server" "${SERVER_STAGE}/install-server.sh"
  tar -czf "${OUT_DIR}/windhop-server-linux-${ARCH}.tar.gz" -C "${SERVER_STAGE}" .
  rm -rf "${SERVER_STAGE}"

  # Package headless client archive (binary + quick installer)
  CLIENT_STAGE="$(mktemp -d)"
  cp "${CLIENT_BIN}" "${CLIENT_STAGE}/windhop"
  cp "${ROOT_DIR}/deploy/install-linux-client.sh" "${CLIENT_STAGE}/install-linux-client.sh"
  chmod +x "${CLIENT_STAGE}/windhop" "${CLIENT_STAGE}/install-linux-client.sh"
  tar -czf "${OUT_DIR}/windhop-client-linux-${ARCH}.tar.gz" -C "${CLIENT_STAGE}" .
  rm -rf "${CLIENT_STAGE}"

  cp "${SERVER_BIN}" "${OUT_DIR}/windhop-server-linux-${ARCH}"
  cp "${CLIENT_BIN}" "${OUT_DIR}/windhop-linux-${ARCH}"
done

echo ""
echo "Packaged Linux static musl artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
