#!/bin/bash
set -euo pipefail

# XyHomeIP Pure-Rust iOS App + NEPacketTunnelProvider Extension Builder
# - Default mode (no Apple Developer account required): builds unsigned/ad-hoc `.app`, `.appex`, `.ipa`, and Simulator `.app`.
# - Signed mode: drop local untracked `ios/signing.local.env` (copied from `ios/signing.env.example`) and re-run.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/ios"

export PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin:/usr/local/bin:$PATH"

# Load optional local signing configuration (strictly gitignored, never committed)
SIGNING_ENV_FILE="${SIGNING_ENV_FILE:-$IOS_DIR/signing.local.env}"
if [[ -f "$SIGNING_ENV_FILE" ]]; then
  echo "[info] Loading local iOS signing config from $SIGNING_ENV_FILE"
  # shellcheck disable=SC1090
  source "$SIGNING_ENV_FILE"
fi

IOS_BUNDLE_ID="${IOS_BUNDLE_ID:-app.xyhomeip.ios}"
IOS_APP_GROUP="${IOS_APP_GROUP:-group.${IOS_BUNDLE_ID}}"
APPLE_TEAM_ID="${APPLE_TEAM_ID:-}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
APP_PROVISIONING_PROFILE="${APP_PROVISIONING_PROFILE:-}"
TUNNEL_PROVISIONING_PROFILE="${TUNNEL_PROVISIONING_PROFILE:-}"
IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
unset IPHONEOS_DEPLOYMENT_TARGET
IOS_MIN_VER="17.0"

APP_VERSION="$(grep -m1 '^version = ' "$IOS_DIR/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
BUILD_SIM="${BUILD_SIM:-1}"
if [[ "${1:-}" == "--device-only" ]]; then
  BUILD_SIM=0
fi

# Resolve Xcode toolchains & SDKs directly (avoids interactive `xcrun` license hangs)
XCODE_DEV_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
TOOLCHAIN_BIN="$XCODE_DEV_DIR/Toolchains/XcodeDefault.xctoolchain/usr/bin"
IOS_CLANG="$TOOLCHAIN_BIN/clang"
IOS_AR="$TOOLCHAIN_BIN/ar"
IOS_RANLIB="$TOOLCHAIN_BIN/ranlib"

IOS_DEVICE_SDK="$XCODE_DEV_DIR/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
IOS_SIM_SDK="$XCODE_DEV_DIR/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk"
MAC_HOST_SDK="/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
if [[ ! -d "$MAC_HOST_SDK" ]]; then
  MAC_HOST_SDK="$XCODE_DEV_DIR/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
fi

if [[ ! -x "$IOS_CLANG" || ! -d "$IOS_DEVICE_SDK" ]]; then
  echo "Error: Xcode iPhoneOS SDK not found under $XCODE_DEV_DIR" >&2
  exit 1
fi

if [[ ! -d "$ROOT_DIR/../traffic-box/crates/tb-config" ]]; then
  echo "Error: companion Rust kernel ../traffic-box not found alongside xy-home-ip" >&2
  exit 1
fi

echo "[1/6] Building shared web UI (Vite + UI Lint)..."
(
  cd "$ROOT_DIR/web"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy npm run build
)
touch "$ROOT_DIR/internal/daemon/ui_dist/.gitkeep"

echo "[2/6] Generating full-bleed iOS AppIcon PNG set..."
ICON_STAGE_DIR="$(mktemp -d /tmp/xyhomeip-ios-icons.XXXXXX)"
ICON_GEN_BIN="$(mktemp /tmp/xyhomeip-ios-genicon.XXXXXX)"
trap 'rm -rf "$ICON_STAGE_DIR" "$ICON_GEN_BIN"' EXIT

"$IOS_CLANG" -isysroot "$MAC_HOST_SDK" -arch arm64 -mmacosx-version-min=14.0 -O2 -fobjc-arc \
  -framework Cocoa "$ROOT_DIR/scripts/gen-icon.m" -o "$ICON_GEN_BIN"
"$ICON_GEN_BIN" --ios-dir "$ICON_STAGE_DIR"

render_plist() {
  local src="$1"
  local dst="$2"
  sed \
    -e "s|__BUNDLE_ID__|${IOS_BUNDLE_ID}|g" \
    -e "s|__APP_GROUP__|${IOS_APP_GROUP}|g" \
    "$src" > "$dst"
  /usr/bin/plutil -lint -s "$dst"
}

echo "[3/6] Compiling pure-Rust iOS device binaries (aarch64-apple-ios, release)..."
(
  cd "$IOS_DIR"
  export SDKROOT="$MAC_HOST_SDK"
  export CC_aarch64_apple_ios="$IOS_CLANG"
  export AR_aarch64_apple_ios="$IOS_AR"
  export RANLIB_aarch64_apple_ios="$IOS_RANLIB"
  export CFLAGS_aarch64_apple_ios="-isysroot $IOS_DEVICE_SDK -arch arm64 -miphoneos-version-min=${IOS_MIN_VER}"
  export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$IOS_CLANG"
  export CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-isysroot -C link-arg=$IOS_DEVICE_SDK -C link-arg=-arch -C link-arg=arm64 -C link-arg=-miphoneos-version-min=${IOS_MIN_VER}"
  cargo build --release --target aarch64-apple-ios -p xyhomeip-ios-app -p xyhomeip-ios-tunnel
)

DIST_IOS_DIR="$ROOT_DIR/dist/ios"
APP_BUNDLE="$DIST_IOS_DIR/XyHomeIP.app"
TUNNEL_APPEX="$APP_BUNDLE/PlugIns/XyHomeIPTunnel.appex"

rm -rf "$DIST_IOS_DIR"
mkdir -p "$APP_BUNDLE/ui_dist" "$TUNNEL_APPEX"

echo "[4/6] Linking XyHomeIPTunnel.appex & assembling dist/ios/XyHomeIP.app..."
cp "$IOS_DIR/target/aarch64-apple-ios/release/xyhomeip-ios-app" "$APP_BUNDLE/XyHomeIP"
chmod +x "$APP_BUNDLE/XyHomeIP"

"$IOS_CLANG" \
  -isysroot "$IOS_DEVICE_SDK" \
  -arch arm64 \
  "-miphoneos-version-min=${IOS_MIN_VER}" \
  -O2 -fobjc-arc -fapplication-extension \
  -Wl,-dead_strip -Wl,-x \
  -e _NSExtensionMain \
  "$IOS_DIR/crates/xyhomeip-ios-tunnel/objc/PacketTunnelProvider.m" \
  "$IOS_DIR/target/aarch64-apple-ios/release/libxyhomeip_ios_tunnel.a" \
  -framework Foundation \
  -framework NetworkExtension \
  -framework Security \
  -lresolv -liconv -lc++ \
  -o "$TUNNEL_APPEX/XyHomeIPTunnel"
chmod +x "$TUNNEL_APPEX/XyHomeIPTunnel"

printf 'APPL????' > "$APP_BUNDLE/PkgInfo"
cp -R "$ROOT_DIR/internal/daemon/ui_dist/." "$APP_BUNDLE/ui_dist/"
rm -f "$APP_BUNDLE/ui_dist/.gitkeep"
cp "$ICON_STAGE_DIR"/AppIcon*.png "$APP_BUNDLE/"

render_plist "$IOS_DIR/crates/xyhomeip-ios-app/Info.plist" "$APP_BUNDLE/Info.plist"
render_plist "$IOS_DIR/crates/xyhomeip-ios-tunnel/Info.plist" "$TUNNEL_APPEX/Info.plist"
render_plist "$IOS_DIR/crates/xyhomeip-ios-app/Entitlements.plist" "$DIST_IOS_DIR/App.entitlements.plist"
render_plist "$IOS_DIR/crates/xyhomeip-ios-tunnel/Entitlements.plist" "$DIST_IOS_DIR/Tunnel.entitlements.plist"

if [[ -n "$TUNNEL_PROVISIONING_PROFILE" && -f "$TUNNEL_PROVISIONING_PROFILE" ]]; then
  cp "$TUNNEL_PROVISIONING_PROFILE" "$TUNNEL_APPEX/embedded.mobileprovision"
fi
if [[ -n "$APP_PROVISIONING_PROFILE" && -f "$APP_PROVISIONING_PROFILE" ]]; then
  cp "$APP_PROVISIONING_PROFILE" "$APP_BUNDLE/embedded.mobileprovision"
fi

if [[ -n "$APPLE_TEAM_ID" && "$CODESIGN_IDENTITY" != "-" ]]; then
  echo "[5/6] Code-signing iOS app & NetworkExtension with identity '$CODESIGN_IDENTITY'..."
  /usr/bin/codesign --force --sign "$CODESIGN_IDENTITY" \
    --entitlements "$DIST_IOS_DIR/Tunnel.entitlements.plist" \
    --timestamp=none "$TUNNEL_APPEX"
  /usr/bin/codesign --force --sign "$CODESIGN_IDENTITY" \
    --entitlements "$DIST_IOS_DIR/App.entitlements.plist" \
    --timestamp=none "$APP_BUNDLE"
  IPA_SUFFIX="signed"
else
  echo "[5/6] Performing ad-hoc signature (unsigned IPA ready for Sideloadly / AltStore / Xcode signing)..."
  /usr/bin/codesign --force --sign - --timestamp=none "$TUNNEL_APPEX"
  /usr/bin/codesign --force --sign - --timestamp=none "$APP_BUNDLE"
  IPA_SUFFIX="unsigned"
fi

IPA_OUT="$DIST_IOS_DIR/XyHomeIP-v${APP_VERSION}-ios-arm64-${IPA_SUFFIX}.ipa"
PAYLOAD_STAGE="$DIST_IOS_DIR/PayloadStage"
rm -rf "$PAYLOAD_STAGE"
mkdir -p "$PAYLOAD_STAGE/Payload"
cp -R "$APP_BUNDLE" "$PAYLOAD_STAGE/Payload/XyHomeIP.app"
(
  cd "$PAYLOAD_STAGE"
  /usr/bin/zip -qry "$IPA_OUT" Payload
)
rm -rf "$PAYLOAD_STAGE"

if [[ "$BUILD_SIM" == "1" && -d "$IOS_SIM_SDK" ]]; then
  echo "[6/6] Building iOS Simulator bundle (aarch64-apple-ios-sim)..."
  (
    cd "$IOS_DIR"
    export SDKROOT="$MAC_HOST_SDK"
    export CC_aarch64_apple_ios_sim="$IOS_CLANG"
    export AR_aarch64_apple_ios_sim="$IOS_AR"
    export RANLIB_aarch64_apple_ios_sim="$IOS_RANLIB"
    export CFLAGS_aarch64_apple_ios_sim="-isysroot $IOS_SIM_SDK -arch arm64 -mios-simulator-version-min=${IOS_MIN_VER}"
    export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER="$IOS_CLANG"
    export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS="-C link-arg=-isysroot -C link-arg=$IOS_SIM_SDK -C link-arg=-arch -C link-arg=arm64 -C link-arg=-mios-simulator-version-min=${IOS_MIN_VER}"
    cargo build --release --target aarch64-apple-ios-sim -p xyhomeip-ios-app -p xyhomeip-ios-tunnel
  )

  DIST_SIM_DIR="$ROOT_DIR/dist/ios-sim"
  SIM_APP="$DIST_SIM_DIR/XyHomeIP.app"
  SIM_APPEX="$SIM_APP/PlugIns/XyHomeIPTunnel.appex"
  rm -rf "$DIST_SIM_DIR"
  mkdir -p "$SIM_APP/ui_dist" "$SIM_APPEX"

  cp "$IOS_DIR/target/aarch64-apple-ios-sim/release/xyhomeip-ios-app" "$SIM_APP/XyHomeIP"
  chmod +x "$SIM_APP/XyHomeIP"

  "$IOS_CLANG" \
    -isysroot "$IOS_SIM_SDK" \
    -arch arm64 \
    "-mios-simulator-version-min=${IOS_MIN_VER}" \
    -O2 -fobjc-arc -fapplication-extension \
    -e _NSExtensionMain \
    "$IOS_DIR/crates/xyhomeip-ios-tunnel/objc/PacketTunnelProvider.m" \
    "$IOS_DIR/target/aarch64-apple-ios-sim/release/libxyhomeip_ios_tunnel.a" \
    -framework Foundation \
    -framework NetworkExtension \
    -framework Security \
    -lresolv -liconv -lc++ \
    -o "$SIM_APPEX/XyHomeIPTunnel"
  chmod +x "$SIM_APPEX/XyHomeIPTunnel"

  printf 'APPL????' > "$SIM_APP/PkgInfo"
  cp -R "$ROOT_DIR/internal/daemon/ui_dist/." "$SIM_APP/ui_dist/"
  rm -f "$SIM_APP/ui_dist/.gitkeep"
  cp "$ICON_STAGE_DIR"/AppIcon*.png "$SIM_APP/"
  render_plist "$IOS_DIR/crates/xyhomeip-ios-app/Info.plist" "$SIM_APP/Info.plist"
  render_plist "$IOS_DIR/crates/xyhomeip-ios-tunnel/Info.plist" "$SIM_APPEX/Info.plist"

  /usr/bin/codesign --force --sign - --timestamp=none "$SIM_APPEX"
  /usr/bin/codesign --force --sign - --timestamp=none "$SIM_APP"
else
  echo "[6/6] Skipping iOS Simulator build."
fi

echo ""
echo "iOS build complete:"
echo "  Device App:      $APP_BUNDLE"
echo "  Tunnel AppEx:    $TUNNEL_APPEX"
echo "  IPA Package:     $IPA_OUT"
if [[ "$BUILD_SIM" == "1" && -d "$ROOT_DIR/dist/ios-sim/XyHomeIP.app" ]]; then
  echo "  Simulator App:   $ROOT_DIR/dist/ios-sim/XyHomeIP.app"
fi
