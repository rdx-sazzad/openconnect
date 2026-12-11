#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.2.0}"
ARCH="${2:-$(uname -m)}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="$(mktemp -d)"

cleanup() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

APP_DIR="${STAGE_DIR}/OpenConnect.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
BIN_DIR="${MACOS_DIR}/bin"
RES_DIR="${CONTENTS_DIR}/Resources"
DMG_ROOT="${STAGE_DIR}/dmg-root"

mkdir -p "${DIST_DIR}" "${MACOS_DIR}" "${BIN_DIR}" "${RES_DIR}" "${DMG_ROOT}"

BIN_SRC="${OPENCONNECT_BIN:-${ROOT_DIR}/client-rs/target/release/openconnect-rs}"
if [[ ! -f "${BIN_SRC}" ]]; then
    echo "error: release binary not found at ${BIN_SRC}" >&2
    exit 1
fi

install -m 0755 "${BIN_SRC}" "${MACOS_DIR}/OpenConnect"
touch "${MACOS_DIR}/installed.flag"
install -m 0755 "${ROOT_DIR}/packaging/macos/vpnc-script" "${BIN_DIR}/vpnc-script"

if [[ -n "${SINGBOX_BIN:-}" && -f "${SINGBOX_BIN}" ]]; then
    install -m 0755 "${SINGBOX_BIN}" "${BIN_DIR}/sing-box"
elif command -v sing-box >/dev/null 2>&1; then
    install -m 0755 "$(command -v sing-box)" "${BIN_DIR}/sing-box"
fi

if [[ "${SKIP_HOST_OPENCONNECT:-0}" != "1" ]]; then
    if [[ -n "${OPENCONNECT_CORE_BIN:-}" && -f "${OPENCONNECT_CORE_BIN}" ]]; then
        install -m 0755 "${OPENCONNECT_CORE_BIN}" "${BIN_DIR}/openconnect"
    elif command -v openconnect >/dev/null 2>&1; then
        install -m 0755 "$(command -v openconnect)" "${BIN_DIR}/openconnect"
    fi
fi

# Make bundled Homebrew openconnect self-contained on Macs without Homebrew when dylibbundler is available
if [[ -f "${BIN_DIR}/openconnect" ]] && command -v dylibbundler >/dev/null 2>&1; then
    mkdir -p "${BIN_DIR}/libs"
    dylibbundler -od -b -x "${BIN_DIR}/openconnect" -d "${BIN_DIR}/libs" -p "@executable_path/libs/" >/dev/null 2>&1 || true
fi

sed "s/__VERSION__/${VERSION}/g" "${ROOT_DIR}/packaging/macos/Info.plist" > "${CONTENTS_DIR}/Info.plist"

ICO_SRC="${ROOT_DIR}/client-rs/assets/app.ico"
if [[ -f "${ICO_SRC}" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
    ICONSET_DIR="${STAGE_DIR}/AppIcon.iconset"
    BASE_PNG="${STAGE_DIR}/app-base.png"
    mkdir -p "${ICONSET_DIR}"

    if command -v magick >/dev/null 2>&1; then
        magick "${ICO_SRC}[0]" -resize 512x512 "${BASE_PNG}" || true
    elif command -v convert >/dev/null 2>&1; then
        convert "${ICO_SRC}[0]" -resize 512x512 "${BASE_PNG}" || true
    else
        sips -s format png "${ICO_SRC}" --out "${BASE_PNG}" >/dev/null 2>&1 || true
    fi

    if [[ -f "${BASE_PNG}" ]]; then
        for size in 16 32 128 256 512; do
            sips -z "${size}" "${size}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${size}x${size}.png" >/dev/null 2>&1 || true
            dbl=$((size * 2))
            sips -z "${dbl}" "${dbl}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${size}x${size}@2x.png" >/dev/null 2>&1 || true
        done
        iconutil -c icns "${ICONSET_DIR}" -o "${RES_DIR}/AppIcon.icns" || true
    fi
fi

if command -v codesign >/dev/null 2>&1; then
    SIGN_ID="${CODESIGN_IDENTITY:--}"
    if [[ "${SIGN_ID}" == "-" ]]; then
        codesign --force --deep --sign - "${APP_DIR}"
    else
        codesign --force --deep --options runtime --timestamp --sign "${SIGN_ID}" "${APP_DIR}"
    fi
fi

cp -R "${APP_DIR}" "${DMG_ROOT}/OpenConnect.app"
ln -s /Applications "${DMG_ROOT}/Applications"

OUT_DMG="${DIST_DIR}/OpenConnect-${VERSION}-macos-${ARCH}.dmg"
rm -f "${OUT_DMG}"
hdiutil create -volname "OpenConnect" -srcfolder "${DMG_ROOT}" -ov -format UDZO -imagekey zlib-level=9 "${OUT_DMG}"

if [[ -n "${NOTARY_PROFILE:-}" ]] && command -v xcrun >/dev/null 2>&1; then
    xcrun notarytool submit "${OUT_DMG}" --keychain-profile "${NOTARY_PROFILE}" --wait
    xcrun stapler staple "${OUT_DMG}"
fi

echo "Built ${OUT_DMG}"

