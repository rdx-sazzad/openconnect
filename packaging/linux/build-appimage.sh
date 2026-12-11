#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.2.0}"
ARCH="${2:-x86_64}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
APPDIR="$(mktemp -d)/OpenConnect.AppDir"

cleanup() {
    rm -rf "$(dirname "${APPDIR}")"
}
trap cleanup EXIT

mkdir -p "${DIST_DIR}" \
    "${APPDIR}/usr/bin/bin" \
    "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps"

BIN_SRC="${OPENCONNECT_BIN:-${ROOT_DIR}/client-rs/target/release/openconnect-rs}"
if [[ ! -f "${BIN_SRC}" ]]; then
    echo "error: release binary not found at ${BIN_SRC}" >&2
    exit 1
fi

install -m 0755 "${BIN_SRC}" "${APPDIR}/usr/bin/openconnect-client"
touch "${APPDIR}/usr/bin/installed.flag"
install -m 0755 "${ROOT_DIR}/packaging/linux/vpnc-script" "${APPDIR}/usr/bin/bin/vpnc-script"

if [[ -n "${SINGBOX_BIN:-}" && -f "${SINGBOX_BIN}" ]]; then
    install -m 0755 "${SINGBOX_BIN}" "${APPDIR}/usr/bin/bin/sing-box"
elif command -v sing-box >/dev/null 2>&1; then
    install -m 0755 "$(command -v sing-box)" "${APPDIR}/usr/bin/bin/sing-box"
fi

if [[ -n "${OPENCONNECT_CORE_BIN:-}" && -f "${OPENCONNECT_CORE_BIN}" ]]; then
    install -m 0755 "${OPENCONNECT_CORE_BIN}" "${APPDIR}/usr/bin/bin/openconnect"
fi

install -m 0644 "${ROOT_DIR}/packaging/linux/openconnect.desktop" "${APPDIR}/openconnect.desktop"
install -m 0644 "${ROOT_DIR}/packaging/linux/openconnect.desktop" "${APPDIR}/usr/share/applications/openconnect.desktop"

if command -v convert >/dev/null 2>&1 && [[ -f "${ROOT_DIR}/client-rs/assets/app.ico" ]]; then
    convert "${ROOT_DIR}/client-rs/assets/app.ico[0]" -resize 256x256 "${APPDIR}/openconnect.png" || true
    if [[ -f "${APPDIR}/openconnect.png" ]]; then
        cp "${APPDIR}/openconnect.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/openconnect.png"
    fi
fi

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(cd "$(dirname "$0")" && pwd)"
export PATH="${HERE}/usr/bin:${HERE}/usr/bin/bin:${PATH}"
exec "${HERE}/usr/bin/openconnect-client" "$@"
EOF
chmod 0755 "${APPDIR}/AppRun"

OUT_APPIMAGE="${DIST_DIR}/OpenConnect-${VERSION}-linux-${ARCH}.AppImage"
if command -v appimagetool >/dev/null 2>&1; then
    ARCH="${ARCH}" appimagetool "${APPDIR}" "${OUT_APPIMAGE}"
    echo "Built ${OUT_APPIMAGE}"
fi

# Also package a portable tar.gz bundle for distros without FUSE/AppImage support
TAR_STAGE="$(dirname "${APPDIR}")/OpenConnect-${VERSION}-linux-${ARCH}"
mkdir -p "${TAR_STAGE}/bin"
install -m 0755 "${BIN_SRC}" "${TAR_STAGE}/OpenConnect"
touch "${TAR_STAGE}/portable.flag"
install -m 0755 "${ROOT_DIR}/packaging/linux/vpnc-script" "${TAR_STAGE}/bin/vpnc-script"
if [[ -f "${APPDIR}/usr/bin/bin/sing-box" ]]; then
    install -m 0755 "${APPDIR}/usr/bin/bin/sing-box" "${TAR_STAGE}/bin/sing-box"
fi
if [[ -f "${APPDIR}/usr/bin/bin/openconnect" ]]; then
    install -m 0755 "${APPDIR}/usr/bin/bin/openconnect" "${TAR_STAGE}/bin/openconnect"
fi
tar -C "$(dirname "${TAR_STAGE}")" -czf "${DIST_DIR}/OpenConnect-${VERSION}-linux-${ARCH}.tar.gz" "$(basename "${TAR_STAGE}")"
echo "Built ${DIST_DIR}/OpenConnect-${VERSION}-linux-${ARCH}.tar.gz"

