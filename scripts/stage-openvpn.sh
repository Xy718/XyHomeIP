#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-all}"

OPENVPN_VER="${OPENVPN_VERSION:-2.6.12}"
OPENSSL_VER="${OPENSSL_VERSION:-3.3.2}"
LZ4_VER="${LZ4_VERSION:-1.10.0}"
LZO_VER="${LZO_VERSION:-2.10}"
WIN_MSI_NAME="OpenVPN-${OPENVPN_VER}-I001-amd64.msi"

MAC_CACHE_DIR="$ROOT_DIR/.cache/openvpn-macos-${OPENVPN_VER}"
WIN_CACHE_DIR="$ROOT_DIR/.cache/openvpn-windows-${OPENVPN_VER}"

stage_macos() {
  local out_bin="$MAC_CACHE_DIR/xyhomeip-openvpn"
  if [[ -x "$out_bin" ]]; then
    if otool -l "$out_bin" | grep -A 4 "LC_BUILD_VERSION" | grep -q "minos 14.0" && \
       lipo -archs "$out_bin" | grep -qw "arm64" && \
       ! otool -L "$out_bin" | tail -n +2 | grep -qvE '(/usr/lib/|/System/Library/)'; then
      echo "[openvpn-macos] Using cached $out_bin"
      return 0
    fi
  fi

  echo "[openvpn-macos] Building static arm64 xyhomeip-openvpn v${OPENVPN_VER} (MACOSX_DEPLOYMENT_TARGET=14.0)..."
  mkdir -p "$MAC_CACHE_DIR"
  local work="/tmp/xyovpn-mac-$$"
  local deps="$work/deps"
  rm -rf "$work"
  mkdir -p "$work/src" "$deps/lib" "$deps/include"
  trap 'rm -rf "$work"' RETURN

  export MACOSX_DEPLOYMENT_TARGET="14.0"
  if command -v xcrun >/dev/null 2>&1; then
    local resolved_sdk
    resolved_sdk="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || xcrun --show-sdk-path 2>/dev/null || true)"
    if [[ -n "$resolved_sdk" && -d "$resolved_sdk" ]]; then
      export SDKROOT="$resolved_sdk"
    fi
  fi
  local common_cflags="-arch arm64 -O2 -mmacosx-version-min=14.0 -ffile-prefix-map=$work=."
  local common_ldflags="-arch arm64 -mmacosx-version-min=14.0"
  local ncpu
  ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

  # 1. Static LZO2
  curl -fLsS "https://www.oberhumer.com/opensource/lzo/download/lzo-${LZO_VER}.tar.gz" -o "$work/src/lzo.tar.gz"
  tar -xzf "$work/src/lzo.tar.gz" -C "$work/src"
  (
    cd "$work/src/lzo-${LZO_VER}"
    CC="clang" CFLAGS="$common_cflags" LDFLAGS="$common_ldflags" \
      ./configure --prefix="$deps" --host=aarch64-apple-darwin --enable-static --disable-shared --disable-dependency-tracking >/dev/null
    make -j"$ncpu" install >/dev/null
  )

  # 2. Static LZ4 (lib target only)
  curl -fLsS "https://github.com/lz4/lz4/releases/download/v${LZ4_VER}/lz4-${LZ4_VER}.tar.gz" -o "$work/src/lz4.tar.gz"
  tar -xzf "$work/src/lz4.tar.gz" -C "$work/src"
  (
    cd "$work/src/lz4-${LZ4_VER}/lib"
    CC="clang" CFLAGS="$common_cflags" BUILD_SHARED=no BUILD_STATIC=yes PREFIX="$deps" make -j"$ncpu" install >/dev/null
  )

  # 3. Static OpenSSL 3
  curl -fLsS "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz" -o "$work/src/openssl.tar.gz"
  tar -xzf "$work/src/openssl.tar.gz" -C "$work/src"
  (
    cd "$work/src/openssl-${OPENSSL_VER}"
    CC="clang" CFLAGS="$common_cflags" LDFLAGS="$common_ldflags" \
      ./Configure darwin64-arm64-cc no-shared no-tests no-docs no-apps \
      --prefix="$deps" --openssldir="/etc/ssl" >/dev/null
    make -j"$ncpu" build_sw >/dev/null
    make install_sw >/dev/null
  )

  # 4. OpenVPN 2.6 linked against static OpenSSL 3 + LZ4 + LZO2
  local ovpn_tgz="$ROOT_DIR/.cache/openvpn-src-${OPENVPN_VER}/openvpn-${OPENVPN_VER}.tar.gz"
  if [[ -f "$ovpn_tgz" ]]; then
    cp "$ovpn_tgz" "$work/src/openvpn.tar.gz"
  else
    curl -fLsS "https://swupdate.openvpn.org/community/releases/openvpn-${OPENVPN_VER}.tar.gz" -o "$work/src/openvpn.tar.gz"
  fi
  tar -xzf "$work/src/openvpn.tar.gz" -C "$work/src"
  (
    cd "$work/src/openvpn-${OPENVPN_VER}"
    PKG_CONFIG_PATH="$deps/lib/pkgconfig" \
    CC="clang" \
    CPPFLAGS="-I$deps/include" \
    CFLAGS="$common_cflags -I$deps/include" \
    LDFLAGS="$common_ldflags -L$deps/lib" \
    OPENSSL_CFLAGS="-I$deps/include" \
    OPENSSL_LIBS="$deps/lib/libssl.a $deps/lib/libcrypto.a" \
    LZ4_CFLAGS="-I$deps/include" \
    LZ4_LIBS="$deps/lib/liblz4.a" \
    LZO_CFLAGS="-I$deps/include" \
    LZO_LIBS="$deps/lib/liblzo2.a" \
      ./configure \
      --host=aarch64-apple-darwin \
      --disable-shared \
      --disable-plugins \
      --disable-unit-tests \
      --disable-dco \
      --disable-pkcs11 \
      --enable-lzo \
      --enable-lz4 \
      --disable-dependency-tracking >/dev/null
    make -j"$ncpu" >/dev/null
    cp src/openvpn/openvpn "$out_bin"
  )

  /usr/bin/strip -x "$out_bin"
  chmod +x "$out_bin"
  codesign --force --sign - "$out_bin"

  # Strict verification: arm64, minos 14.0, system dylibs only, zero host user paths
  if ! lipo -archs "$out_bin" | grep -qw "arm64"; then
    echo "Error: xyhomeip-openvpn is not arm64" >&2
    exit 1
  fi
  if ! otool -l "$out_bin" | grep -A 4 "LC_BUILD_VERSION" | grep -q "minos 14.0"; then
    echo "Error: xyhomeip-openvpn does not carry minos 14.0" >&2
    exit 1
  fi
  if otool -L "$out_bin" | tail -n +2 | grep -qvE '(/usr/lib/|/System/Library/)'; then
    echo "Error: xyhomeip-openvpn contains non-system dynamic library references:" >&2
    otool -L "$out_bin" >&2
    exit 1
  fi
  if strings "$out_bin" | grep -qi "/Users/"; then
    echo "Error: xyhomeip-openvpn contains /Users/ path leak" >&2
    exit 1
  fi
  "$out_bin" --version | head -n 3 || true
}

stage_windows() {
  local req_files=(
    "xyhomeip-openvpn.exe"
    "libssl-3-x64.dll"
    "libcrypto-3-x64.dll"
    "libpkcs11-helper-1.dll"
    "vcruntime140.dll"
    "legacy.dll"
  )
  local all_ok=1
  for f in "${req_files[@]}"; do
    if [[ ! -s "$WIN_CACHE_DIR/$f" ]]; then
      all_ok=0
      break
    fi
  done
  if [[ "$all_ok" == "1" ]]; then
    echo "[openvpn-windows] Using cached binaries in $WIN_CACHE_DIR"
    return 0
  fi

  echo "[openvpn-windows] Staging official signed OpenVPN v${OPENVPN_VER} Windows amd64 binaries..."
  mkdir -p "$WIN_CACHE_DIR"
  local msi_path="$WIN_CACHE_DIR/$WIN_MSI_NAME"
  if [[ ! -s "$msi_path" ]]; then
    curl -fLsS "https://swupdate.openvpn.org/community/releases/${WIN_MSI_NAME}" -o "$msi_path"
  fi

  local sz_bin=""
  if command -v 7z >/dev/null 2>&1; then
    sz_bin="7z"
  elif command -v 7zz >/dev/null 2>&1; then
    sz_bin="7zz"
  elif command -v brew >/dev/null 2>&1; then
    brew install sevenzip >/dev/null 2>&1 || brew install p7zip >/dev/null 2>&1 || true
    if command -v 7zz >/dev/null 2>&1; then
      sz_bin="7zz"
    elif command -v 7z >/dev/null 2>&1; then
      sz_bin="7z"
    fi
  fi
  if [[ -z "$sz_bin" ]]; then
    echo "Error: 7z/7zz is required to unpack $WIN_MSI_NAME" >&2
    exit 1
  fi

  local unpack_dir
  unpack_dir="$(mktemp -d /tmp/xyovpn-win-XXXXXX)"
  "$sz_bin" x -y "$msi_path" -o"$unpack_dir" >/dev/null

  cp "$unpack_dir/bin.openvpn.exe" "$WIN_CACHE_DIR/xyhomeip-openvpn.exe"
  cp "$unpack_dir/libssl_3_x64.dll" "$WIN_CACHE_DIR/libssl-3-x64.dll"
  cp "$unpack_dir/libcrypto_3_x64.dll" "$WIN_CACHE_DIR/libcrypto-3-x64.dll"
  cp "$unpack_dir/libpkcs11_helper_1.dll" "$WIN_CACHE_DIR/libpkcs11-helper-1.dll"
  cp "$unpack_dir/vcruntime140.dll" "$WIN_CACHE_DIR/vcruntime140.dll"
  cp "$unpack_dir/legacy.dll" "$WIN_CACHE_DIR/legacy.dll"
  rm -rf "$unpack_dir" "$WIN_CACHE_DIR/msi_tmp"

  ls -lh "$WIN_CACHE_DIR/xyhomeip-openvpn.exe" "$WIN_CACHE_DIR/"*.dll
}

case "$TARGET" in
  macos)
    stage_macos
    ;;
  windows)
    stage_windows
    ;;
  all)
    stage_macos
    stage_windows
    ;;
  *)
    echo "Usage: $0 [macos|windows|all]" >&2
    exit 1
    ;;
esac
