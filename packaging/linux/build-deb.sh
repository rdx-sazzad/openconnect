#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.2.0}"
ARCH="${2:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="$(mktemp -d)"

cleanup() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p "${DIST_DIR}" \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/opt/openconnect/bin" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/polkit-1/actions" \
    "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps"

BIN_SRC="${OPENCONNECT_BIN:-${ROOT_DIR}/client-rs/target/release/openconnect-rs}"
if [[ ! -f "${BIN_SRC}" ]]; then
    echo "error: release binary not found at ${BIN_SRC}" >&2
    exit 1
fi

install -m 0755 "${BIN_SRC}" "${STAGE_DIR}/opt/openconnect/OpenConnect"
touch "${STAGE_DIR}/opt/openconnect/installed.flag"
install -m 0755 "${ROOT_DIR}/packaging/linux/vpnc-script" "${STAGE_DIR}/opt/openconnect/bin/vpnc-script"

if [[ -n "${SINGBOX_BIN:-}" && -f "${SINGBOX_BIN}" ]]; then
    install -m 0755 "${SINGBOX_BIN}" "${STAGE_DIR}/opt/openconnect/bin/sing-box"
elif command -v sing-box >/dev/null 2>&1; then
    install -m 0755 "$(command -v sing-box)" "${STAGE_DIR}/opt/openconnect/bin/sing-box"
fi

if [[ -n "${OPENCONNECT_CORE_BIN:-}" && -f "${OPENCONNECT_CORE_BIN}" ]]; then
    install -m 0755 "${OPENCONNECT_CORE_BIN}" "${STAGE_DIR}/opt/openconnect/bin/openconnect"
fi

ln -sf /opt/openconnect/OpenConnect "${STAGE_DIR}/usr/bin/openconnect-client"
install -m 0644 "${ROOT_DIR}/packaging/linux/openconnect.desktop" "${STAGE_DIR}/usr/share/applications/openconnect.desktop"
install -m 0644 "${ROOT_DIR}/packaging/linux/com.openconnect.policy" "${STAGE_DIR}/usr/share/polkit-1/actions/com.openconnect.policy"

if command -v convert >/dev/null 2>&1 && [[ -f "${ROOT_DIR}/client-rs/assets/app.ico" ]]; then
    convert "${ROOT_DIR}/client-rs/assets/app.ico[0]" -resize 256x256 "${STAGE_DIR}/usr/share/icons/hicolor/256x256/apps/openconnect.png" || true
fi

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: openconnect-client
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: libc6, libgtk-3-0t64 | libgtk-3-0, libxcb1, libxdo3, openconnect, curl
Recommends: policykit-1 | pkexec, libayatana-appindicator3-1 | libappindicator3-1, zenity | kdialog
Maintainer: OpenConnect Client Contributors <maintainers@openconnect-client.local>
Description: Modern OpenConnect, V2Ray/Xray, WireGuard & Shadowsocks multi-profile VPN client
 Desktop VPN and per-application proxy router supporting OpenConnect SSL VPN,
 V2Ray/Xray (VLESS, VMess, Trojan, Hysteria2, TUIC), WireGuard, Shadowsocks,
 SOCKS5, DNS-over-HTTPS/TLS/QUIC, split tunneling, and per-app bandwidth shaping.
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v setcap >/dev/null 2>&1; then
    if [[ -f /opt/openconnect/bin/sing-box ]]; then
        setcap cap_net_admin,cap_net_bind_service+ep /opt/openconnect/bin/sing-box || true
    fi
    if [[ -f /opt/openconnect/bin/openconnect ]]; then
        setcap cap_net_admin,cap_net_bind_service+ep /opt/openconnect/bin/openconnect || true
    fi
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q /usr/share/icons/hicolor || true
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

OUT_DEB="${DIST_DIR}/openconnect-client_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group -Zxz "${STAGE_DIR}" "${OUT_DEB}"
echo "Built ${OUT_DEB}"

