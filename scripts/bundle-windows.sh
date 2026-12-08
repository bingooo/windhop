#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXE_PATH="${ROOT_DIR}/target/x86_64-pc-windows-gnu/release/windhop.exe"
OUT_DIR="${ROOT_DIR}/target/release/windhop-windows-amd64"
ZIP_PATH="${ROOT_DIR}/target/release/windhop-windows-amd64.zip"

echo "Building Windows x64 binary windhop.exe via cargo-zigbuild..."
(cd "${ROOT_DIR}" && cargo zigbuild --release -p windhop-desktop --target x86_64-pc-windows-gnu)

rm -rf "${OUT_DIR}" "${ZIP_PATH}"
mkdir -p "${OUT_DIR}"
cp "${EXE_PATH}" "${OUT_DIR}/windhop.exe"

(cd "${ROOT_DIR}/target/release" && zip -rq "$(basename "${ZIP_PATH}")" "$(basename "${OUT_DIR}")")
echo "Packaged Windows x64 bundle (zero-config single exe): ${ZIP_PATH}"
ls -lh "${EXE_PATH}" "${ZIP_PATH}"
