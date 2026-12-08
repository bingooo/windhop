#!/usr/bin/env bash
set -euo pipefail

# Build and package Windows amd64 client into target/dist/windhop-windows-amd64.zip.
# - On native Windows (MSYS/Git Bash/CI windows-latest): builds x86_64-pc-windows-msvc via cargo.
# - On macOS/Linux: cross-compiles x86_64-pc-windows-gnu via cargo-zigbuild.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/target/dist"
ZIP_PATH="${DIST_DIR}/windhop-windows-amd64.zip"
mkdir -p "${DIST_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

UNAME_S="$(uname -s || true)"
if [[ "${UNAME_S}" == MINGW* || "${UNAME_S}" == MSYS* || "${UNAME_S}" == CYGWIN* || "${OS:-}" == "Windows_NT" ]]; then
  TARGET="x86_64-pc-windows-msvc"
  echo "==> Building Windows x64 binary (${TARGET}, native MSVC) ..."
  (cd "${ROOT_DIR}" && cargo build --release -p windhop-desktop --target "${TARGET}")
else
  TARGET="x86_64-pc-windows-gnu"
  echo "==> Cross-compiling Windows x64 binary (${TARGET}, cargo-zigbuild) ..."
  (cd "${ROOT_DIR}" && cargo zigbuild --release -p windhop-desktop --target "${TARGET}")
fi

EXE_PATH="${ROOT_DIR}/target/${TARGET}/release/windhop.exe"
STAGE_DIR="$(mktemp -d)"
cp "${EXE_PATH}" "${STAGE_DIR}/windhop.exe"

rm -f "${ZIP_PATH}"
if command -v zip >/dev/null 2>&1; then
  (cd "${STAGE_DIR}" && zip -rq "${ZIP_PATH}" "windhop.exe")
else
  WIN_STAGE="$(cygpath -w "${STAGE_DIR}")"
  WIN_ZIP="$(cygpath -w "${ZIP_PATH}")"
  powershell.exe -NoProfile -Command "Compress-Archive -Path '${WIN_STAGE}\\windhop.exe' -DestinationPath '${WIN_ZIP}' -Force"
fi
rm -rf "${STAGE_DIR}"

echo ""
echo "Packaged Windows archive in ${DIST_DIR}:"
ls -lh "${ZIP_PATH}"
