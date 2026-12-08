#!/usr/bin/env bash
set -euo pipefail

# Build macOS Windhop.app bundles and package .dmg installers into target/dist/:
#   - windhop-macos-arm64.dmg
#   - windhop-macos-amd64.dmg
#
# Usage: bash scripts/build-macos.sh [arm64|amd64|all]

ARCH_FILTER="${1:-all}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/target/dist"
mkdir -p "${DIST_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

VERSION="$(grep -m1 '^version =' "${ROOT_DIR}/Cargo.toml" | cut -d'"' -f2 || true)"
VERSION="${VERSION:-0.2.0}"
HOST_ARCH="$(uname -m)"

case "${ARCH_FILTER}" in
  arm64) TARGETS=("aarch64-apple-darwin:arm64") ;;
  amd64) TARGETS=("x86_64-apple-darwin:amd64") ;;
  all)   TARGETS=("aarch64-apple-darwin:arm64" "x86_64-apple-darwin:amd64") ;;
  *)
    echo "Usage: $0 [arm64|amd64|all]" >&2
    exit 1
    ;;
esac

write_app_bundle() {
  local bin_path="$1"
  local app_dir="$2"

  rm -rf "${app_dir}"
  mkdir -p "${app_dir}/Contents/MacOS" "${app_dir}/Contents/Resources"
  cp "${bin_path}" "${app_dir}/Contents/MacOS/windhop"
  chmod +x "${app_dir}/Contents/MacOS/windhop"

  if [[ -f "${ROOT_DIR}/assets/AppIcon.icns" ]]; then
    cp "${ROOT_DIR}/assets/AppIcon.icns" "${app_dir}/Contents/Resources/AppIcon.icns"
  fi

  cat > "${app_dir}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>windhop</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.windhop.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Windhop</string>
  <key>CFBundleDisplayName</key>
  <string>Windhop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST
}

for entry in "${TARGETS[@]}"; do
  TARGET="${entry%%:*}"
  ARCH="${entry##*:}"

  echo "==> Building windhop-desktop (${TARGET}) ..."
  (cd "${ROOT_DIR}" && cargo build --release -p windhop-desktop --target "${TARGET}")

  BIN_PATH="${ROOT_DIR}/target/${TARGET}/release/windhop"
  STAGE_DIR="$(mktemp -d)"
  APP_DIR="${STAGE_DIR}/Windhop.app"

  write_app_bundle "${BIN_PATH}" "${APP_DIR}"
  ln -s /Applications "${STAGE_DIR}/Applications"

  DMG_PATH="${DIST_DIR}/windhop-macos-${ARCH}.dmg"
  rm -f "${DMG_PATH}"
  hdiutil create -volname "Windhop" -srcfolder "${STAGE_DIR}" -ov -format UDZO "${DMG_PATH}" >/dev/null

  # Keep local runnable Windhop.app synced for the current host architecture
  if [[ ( "${HOST_ARCH}" == "arm64" && "${ARCH}" == "arm64" ) || ( "${HOST_ARCH}" == "x86_64" && "${ARCH}" == "amd64" ) ]]; then
    rm -rf "${ROOT_DIR}/target/release/Windhop.app"
    mkdir -p "${ROOT_DIR}/target/release"
    cp -R "${APP_DIR}" "${ROOT_DIR}/target/release/Windhop.app"
  fi

  rm -rf "${STAGE_DIR}"
done

echo ""
echo "Packaged macOS DMG installers in ${DIST_DIR}:"
ls -lh "${DIST_DIR}"/windhop-macos-*.dmg
