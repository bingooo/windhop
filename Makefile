.PHONY: help check test build release bundle-macos build-windows build-linux-arm64 build-linux-amd64 build-android-ffi build-android-apk

PROXY_ENV ?=

help:
	@echo "Windhop Build Targets:"
	@echo "  make check              - Type-check entire Rust workspace"
	@echo "  make test               - Run all unit + end-to-end integration tests"
	@echo "  make release            - Build optimized native binaries (windhop-server & windhop)"
	@echo "  make bundle-macos       - Package macOS menu-bar Windhop.app bundle (LSUIElement)"
	@echo "  make build-windows      - Cross-compile Windows x64 GUI client (windhop.exe) via cargo-zigbuild"
	@echo "  make build-android-ffi  - Cross-compile libwindhop_ffi.so (arm64-v8a) via cargo-ndk"
	@echo "  make build-android-apk  - Build Android arm64-v8a APK (Rust FFI + hev-socks5-tunnel)"
	@echo "  make build-linux-arm64  - Cross-compile static Linux arm64 server via cargo-zigbuild"
	@echo "  make build-linux-amd64  - Cross-compile static Linux amd64 server via cargo-zigbuild"

check:
	$(PROXY_ENV) cargo check --workspace --tests

test:
	$(PROXY_ENV) cargo test --workspace

build:
	$(PROXY_ENV) cargo build --workspace

release:
	$(PROXY_ENV) cargo build --workspace --release

bundle-macos: release
	bash scripts/bundle-macos-app.sh

# Requires: rustup + `rustup target add x86_64-pc-windows-gnu` + `zig` + `cargo-zigbuild`
build-windows:
	$(PROXY_ENV) cargo zigbuild --release -p windhop-desktop --target x86_64-pc-windows-gnu
	bash scripts/bundle-windows.sh

# Requires: rustup + `rustup target add aarch64-unknown-linux-musl` + `zig` + `cargo-zigbuild`
build-linux-arm64:
	$(PROXY_ENV) cargo zigbuild --release -p windhop-server --target aarch64-unknown-linux-musl

# Requires: rustup + `rustup target add x86_64-unknown-linux-musl` + `zig` + `cargo-zigbuild`
build-linux-amd64:
	$(PROXY_ENV) cargo zigbuild --release -p windhop-server --target x86_64-unknown-linux-musl

ANDROID_NDK_HOME ?= $(HOME)/Library/Android/sdk/ndk/25.0.8775105
ANDROID_JAVA_HOME ?= /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home

# Requires: `rustup target add aarch64-linux-android` + `cargo install cargo-ndk`
build-android-ffi:
	ANDROID_NDK_HOME="$(ANDROID_NDK_HOME)" $(PROXY_ENV) cargo ndk -t arm64-v8a -P 26 -o apps/android/app/src/main/jniLibs build -p windhop-ffi --release

build-android-apk: build-android-ffi
	cd apps/android && JAVA_HOME="$(ANDROID_JAVA_HOME)" ANDROID_NDK_HOME="$(ANDROID_NDK_HOME)" ./gradlew assembleDebug assembleRelease --no-daemon
