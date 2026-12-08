.PHONY: help check test release dist checksums \
        build-linux build-linux-amd64 build-linux-arm64 \
        build-macos build-macos-arm64 build-macos-amd64 \
        build-windows build-android-ffi build-android

export PATH := $(HOME)/.cargo/bin:$(PATH)
PROXY_ENV ?=

help:
	@echo "Windhop Build Targets (packages output to target/dist/):"
	@echo "  make check              - Type-check entire Rust workspace"
	@echo "  make test               - Run all unit + end-to-end integration tests"
	@echo "  make release            - Build native host release binaries"
	@echo "  make build-linux        - Build static Linux amd64 + arm64 server & client (.tar.gz)"
	@echo "  make build-linux-amd64  - Build static Linux amd64 server & client (.tar.gz)"
	@echo "  make build-linux-arm64  - Build static Linux arm64 server & client (.tar.gz)"
	@echo "  make build-macos        - Build macOS arm64 + amd64 .dmg installers"
	@echo "  make build-macos-arm64  - Build macOS arm64 .dmg installer"
	@echo "  make build-macos-amd64  - Build macOS amd64 .dmg installer"
	@echo "  make build-windows      - Build Windows amd64 .zip package"
	@echo "  make build-android-ffi  - Cross-compile libwindhop_ffi.so (arm64-v8a)"
	@echo "  make build-android      - Build Android arm64-v8a Release APK"
	@echo "  make dist               - Build all targets supported on host + SHA256SUMS.txt"

check:
	$(PROXY_ENV) cargo check --workspace --tests

test:
	$(PROXY_ENV) cargo test --workspace

release:
	$(PROXY_ENV) cargo build --workspace --release

build-linux:
	$(PROXY_ENV) bash scripts/build-linux.sh all

build-linux-amd64:
	$(PROXY_ENV) bash scripts/build-linux.sh amd64

build-linux-arm64:
	$(PROXY_ENV) bash scripts/build-linux.sh arm64

build-macos:
	$(PROXY_ENV) bash scripts/build-macos.sh all

build-macos-arm64:
	$(PROXY_ENV) bash scripts/build-macos.sh arm64

build-macos-amd64:
	$(PROXY_ENV) bash scripts/build-macos.sh amd64

build-windows:
	$(PROXY_ENV) bash scripts/build-windows.sh

build-android-ffi:
	$(PROXY_ENV) cargo ndk -t arm64-v8a -P 26 -o apps/android/app/src/main/jniLibs build -p windhop-ffi --release

build-android:
	$(PROXY_ENV) bash scripts/build-android.sh

checksums:
	bash scripts/checksums.sh

dist: build-linux build-macos build-windows build-android checksums
	@echo "All release artifacts ready in target/dist/"
