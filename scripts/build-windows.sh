#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "${SDKROOT:-}" ]] && command -v xcrun >/dev/null 2>&1; then
  RESOLVED_SDK="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [[ -n "$RESOLVED_SDK" && -d "$RESOLVED_SDK" ]]; then
    export SDKROOT="$RESOLVED_SDK"
  fi
fi
VERSION="$(sed -n 's/^const DaemonVersion = "\(.*\)"/\1/p' "$ROOT_DIR/internal/daemon/server.go" | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "Error: failed to read DaemonVersion from internal/daemon/server.go" >&2
  exit 1
fi

SINGBOX_VERSION="${SINGBOX_VERSION:-1.13.19}"
WINTUN_VERSION="${WINTUN_VERSION:-0.14.1}"
CACHE_DIR="$ROOT_DIR/.cache/sing-box-windows-$SINGBOX_VERSION"
WINTUN_CACHE_DIR="$ROOT_DIR/.cache/wintun-$WINTUN_VERSION"
STAGE_ROOT="$(mktemp -d /tmp/xyhomeip-win-stage.XXXXXX)"
PNG_TMP="$(mktemp -d /tmp/xyhomeip-win-icons.XXXXXX)"
ICON_GEN_BIN="$(mktemp /tmp/xyhomeip-genicon-win.XXXXXX)"
PAYLOAD_ZIP="$ROOT_DIR/cmd/xyhomeip-setup/payload/XyHomeIP-windows-payload.zip"
WIN_SYSO_TRAY="$ROOT_DIR/cmd/xyhomeip-win/rsrc_windows_amd64.syso"
WIN_SYSO_DAEMON="$ROOT_DIR/cmd/xyhomeipd/rsrc_windows_amd64.syso"
WIN_SYSO_SETUP="$ROOT_DIR/cmd/xyhomeip-setup/rsrc_windows_amd64.syso"

cleanup() {
  rm -rf "$STAGE_ROOT" "$PNG_TMP" "$ICON_GEN_BIN"
  rm -f "$PAYLOAD_ZIP" "$WIN_SYSO_TRAY" "$WIN_SYSO_DAEMON" "$WIN_SYSO_SETUP"
}
trap cleanup EXIT

mkdir -p "$ROOT_DIR/dist" "$CACHE_DIR" "$WINTUN_CACHE_DIR" "$STAGE_ROOT/XyHomeIP"

if [[ "${SKIP_WEB_BUILD:-0}" != "1" ]]; then
  echo "[1/6] Building Shadcn UI frontend..."
  (
    export PATH="/usr/local/bin:/opt/homebrew/bin:$HOME/.nvm/versions/node/v24.13.0/bin:$PATH"
    cd "$ROOT_DIR/web"
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy npm run build
  )
  touch "$ROOT_DIR/internal/daemon/ui_dist/.gitkeep"
else
  echo "[1/6] Skipping frontend build (SKIP_WEB_BUILD=1)..."
fi

echo "[2/6] Generating Windows AppIcon.ico & High-DPI PE resources (.syso)..."
clang -O2 -fobjc-arc -framework Cocoa "$ROOT_DIR/scripts/gen-icon.m" -o "$ICON_GEN_BIN"
"$ICON_GEN_BIN" --png-dir "$PNG_TMP"
python3 "$ROOT_DIR/scripts/gen-win-syso.py" \
  --png-dir "$PNG_TMP" \
  --ico "$STAGE_ROOT/XyHomeIP/AppIcon.ico" \
  --version "$VERSION" \
  --tray-syso "$WIN_SYSO_TRAY" \
  --daemon-syso "$WIN_SYSO_DAEMON" \
  --setup-syso "$WIN_SYSO_SETUP"

echo "[3/6] Preparing traffic-box.exe, official sing-box v${SINGBOX_VERSION}, and signed wintun.dll v${WINTUN_VERSION}..."
TRAFFICBOX_TAG="${TRAFFIC_BOX_TAG:-v1.0.8}"
TRAFFICBOX_REPO="${TRAFFIC_BOX_REPO:-Xy718/traffic-box}"
TRAFFICBOX_CACHE_DIR="$ROOT_DIR/.cache/traffic-box-windows"
TRAFFICBOX_WIN_SRC="${TRAFFIC_BOX_WIN_BIN:-}"
if [[ -z "$TRAFFICBOX_WIN_SRC" ]]; then
  for candidate in \
    "$ROOT_DIR/../traffic-box/target/x86_64-pc-windows-gnu/release/traffic-box.exe" \
    "$ROOT_DIR/../traffic-box/target/x86_64-pc-windows-msvc/release/traffic-box.exe" \
    "$TRAFFICBOX_CACHE_DIR/traffic-box.exe"; do
    if [[ -f "$candidate" ]]; then
      TRAFFICBOX_WIN_SRC="$candidate"
      break
    fi
  done
fi
if [[ -z "$TRAFFICBOX_WIN_SRC" || ! -f "$TRAFFICBOX_WIN_SRC" ]]; then
  mkdir -p "$TRAFFICBOX_CACHE_DIR"
  TB_TMP="$(mktemp -d /tmp/xyhomeip-tb-dl.XXXXXX)"
  if curl -fL "https://github.com/${TRAFFICBOX_REPO}/releases/download/${TRAFFICBOX_TAG}/traffic-box-${TRAFFICBOX_TAG}-windows-amd64.exe" \
    -o "$TB_TMP/traffic-box.exe" 2>/dev/null && [[ -s "$TB_TMP/traffic-box.exe" ]]; then
    cp "$TB_TMP/traffic-box.exe" "$TRAFFICBOX_CACHE_DIR/traffic-box.exe"
    TRAFFICBOX_WIN_SRC="$TRAFFICBOX_CACHE_DIR/traffic-box.exe"
  elif command -v gh >/dev/null 2>&1 && gh release download "$TRAFFICBOX_TAG" -R "$TRAFFICBOX_REPO" \
    -p "traffic-box-${TRAFFICBOX_TAG}-windows-amd64.exe" \
    -D "$TB_TMP"; then
    cp "$TB_TMP/traffic-box-${TRAFFICBOX_TAG}-windows-amd64.exe" "$TRAFFICBOX_CACHE_DIR/traffic-box.exe"
    TRAFFICBOX_WIN_SRC="$TRAFFICBOX_CACHE_DIR/traffic-box.exe"
  fi
  rm -rf "$TB_TMP"
fi
if [[ -z "$TRAFFICBOX_WIN_SRC" || ! -f "$TRAFFICBOX_WIN_SRC" ]]; then
  echo "Error: traffic-box.exe not found (set TRAFFIC_BOX_WIN_BIN or build ../traffic-box for x86_64-pc-windows-gnu)" >&2
  exit 1
fi
cp "$TRAFFICBOX_WIN_SRC" "$STAGE_ROOT/XyHomeIP/traffic-box.exe"

if [[ ! -f "$WINTUN_CACHE_DIR/wintun.dll" ]]; then
  WT_ARCHIVE="$WINTUN_CACHE_DIR/wintun-${WINTUN_VERSION}.zip"
  rm -f "$WT_ARCHIVE"
  curl -fL "https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip" -o "$WT_ARCHIVE"
  unzip -q -j "$WT_ARCHIVE" "wintun/bin/amd64/wintun.dll" -d "$WINTUN_CACHE_DIR"
  rm -f "$WT_ARCHIVE"
fi
cp "$WINTUN_CACHE_DIR/wintun.dll" "$STAGE_ROOT/XyHomeIP/wintun.dll"

if [[ ! -f "$CACHE_DIR/sing-box.exe" ]]; then
  SB_ARCHIVE="$CACHE_DIR/sing-box-${SINGBOX_VERSION}-windows-amd64.zip"
  rm -f "$SB_ARCHIVE"
  curl -fL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-windows-amd64.zip" \
    -o "$SB_ARCHIVE"
  unzip -q -j "$SB_ARCHIVE" "*/sing-box.exe" -d "$CACHE_DIR"
  rm -f "$SB_ARCHIVE"
fi
cp "$CACHE_DIR/sing-box.exe" "$STAGE_ROOT/XyHomeIP/sing-box.exe"

echo "[3.5/6] Staging signed OpenVPN 2.6 Windows engine (xyhomeip-openvpn.exe + runtime DLLs)..."
bash "$ROOT_DIR/scripts/stage-openvpn.sh" windows
OPENVPN_VERSION="${OPENVPN_VERSION:-2.6.12}"
OPENVPN_WIN_DIR="$ROOT_DIR/.cache/openvpn-windows-${OPENVPN_VERSION}"
for f in xyhomeip-openvpn.exe libssl-3-x64.dll libcrypto-3-x64.dll libpkcs11-helper-1.dll vcruntime140.dll legacy.dll; do
  if [[ ! -f "$OPENVPN_WIN_DIR/$f" ]]; then
    echo "Error: required Windows OpenVPN runtime file missing: $OPENVPN_WIN_DIR/$f" >&2
    exit 1
  fi
  cp "$OPENVPN_WIN_DIR/$f" "$STAGE_ROOT/XyHomeIP/$f"
done

echo "[4/6] Cross-compiling Windows daemon (xyhomeipd.exe) & System Tray UI (XyHomeIP.exe)..."
cd "$ROOT_DIR"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui" \
  -o "$STAGE_ROOT/XyHomeIP/xyhomeipd.exe" ./cmd/xyhomeipd

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui -X main.appVersion=${VERSION}" \
  -o "$STAGE_ROOT/XyHomeIP/XyHomeIP.exe" ./cmd/xyhomeip-win

PORTABLE_ZIP="$ROOT_DIR/dist/XyHomeIP-v${VERSION}-windows-amd64.zip"
rm -f "$PORTABLE_ZIP"
echo "[5/6] Packaging portable archive: $(basename "$PORTABLE_ZIP")..."
(
  cd "$STAGE_ROOT"
  zip -9 -q -r -X "$PORTABLE_ZIP" XyHomeIP
)

SETUP_EXE="$ROOT_DIR/dist/XyHomeIP-v${VERSION}-windows-amd64-setup.exe"
rm -f "$SETUP_EXE"
echo "[6/6] Compiling self-contained Windows one-click installer: $(basename "$SETUP_EXE")..."
cp "$PORTABLE_ZIP" "$PAYLOAD_ZIP"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "-w -H=windowsgui -X main.setupVersion=${VERSION}" \
  -o "$SETUP_EXE" ./cmd/xyhomeip-setup

echo "Windows build complete:"
ls -lh "$PORTABLE_ZIP" "$SETUP_EXE"
