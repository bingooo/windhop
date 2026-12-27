#!/usr/bin/env bash
set -euo pipefail

# Build Android arm64-v8a Rust FFI (.so) and Release APK into target/dist/windhop-android-arm64-v8a.apk.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/target/dist"
OUT_APK="${DIST_DIR}/windhop-android-arm64-v8a.apk"
mkdir -p "${DIST_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
  if [[ -d "${HOME}/Library/Android/sdk/ndk/25.0.8775105" ]]; then
    export ANDROID_NDK_HOME="${HOME}/Library/Android/sdk/ndk/25.0.8775105"
  elif [[ -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME}/ndk" ]]; then
    FIRST_NDK="$(ls -1 "${ANDROID_HOME}/ndk" | sort -V | tail -n 1 || true)"
    if [[ -n "${FIRST_NDK}" ]]; then
      export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${FIRST_NDK}"
    fi
  elif [[ -d "${HOME}/Library/Android/sdk/ndk" ]]; then
    FIRST_NDK="$(ls -1 "${HOME}/Library/Android/sdk/ndk" | sort -V | tail -n 1 || true)"
    if [[ -n "${FIRST_NDK}" ]]; then
      export ANDROID_NDK_HOME="${HOME}/Library/Android/sdk/ndk/${FIRST_NDK}"
    fi
  fi
fi

if [[ ( -z "${JAVA_HOME:-}" || ! -d "${JAVA_HOME}" ) && -d "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home" ]]; then
  export JAVA_HOME="/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
fi

echo "==> Building Android FFI libwindhop_ffi.so (arm64-v8a) ..."
(cd "${ROOT_DIR}" && cargo ndk -t arm64-v8a -P 26 -o apps/android/app/src/main/jniLibs build -p windhop-ffi --release)

if [[ -d "${ROOT_DIR}/crates/tsnet-go" ]]; then
  if command -v go >/dev/null 2>&1; then
    NDK_HOST_TAG="$(ls -1 "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" | head -n 1 || true)"
    NDK_CC="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${NDK_HOST_TAG}/bin/aarch64-linux-android26-clang"
    if [[ ! -x "${NDK_CC}" ]]; then
      echo "Error: Android NDK clang not found at ${NDK_CC}" >&2
      exit 1
    fi
    echo "==> Building Android Tailscale helper libwindhop_tsnet.so (arm64-v8a, GOOS=android Bionic PIE) ..."
    mkdir -p "${ROOT_DIR}/apps/android/app/src/main/jniLibs/arm64-v8a"
    (
      cd "${ROOT_DIR}/crates/tsnet-go" && \
      GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="${NDK_CC}" \
      go build -trimpath -ldflags="-s -w" \
        -o "${ROOT_DIR}/apps/android/app/src/main/jniLibs/arm64-v8a/libwindhop_tsnet.so" .
    )
  else
    echo "Warning: 'go' not found on PATH; skipping libwindhop_tsnet.so build" >&2
  fi
fi

echo "==> Building Android Release APK ..."
(cd "${ROOT_DIR}/apps/android" && ./gradlew assembleRelease --no-daemon)

APK_SRC="$(find "${ROOT_DIR}/apps/android/app/build/outputs/apk" -type f -name "windhop-android-arm64-v8a.apk" | head -n 1 || true)"
if [[ -z "${APK_SRC}" || ! -f "${APK_SRC}" ]]; then
  echo "Error: built APK windhop-android-arm64-v8a.apk not found under apps/android/app/build/outputs/apk" >&2
  exit 1
fi

cp "${APK_SRC}" "${OUT_APK}"
echo ""
echo "Packaged Android APK in ${DIST_DIR}:"
ls -lh "${OUT_APK}"
