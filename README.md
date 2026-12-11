# OpenConnect Client

Desktop VPN and proxy client written in Rust (`egui`/`eframe`). It wraps `sing-box`, OpenConnect, and an optional `xray-core` sidecar into one native app with per-app routing, bandwidth limits, DNS controls, and live traffic stats.

![OpenConnect Client](docs/screenshot.png)

## Supported protocols

- V2Ray / Xray via `sing-box` (or `xray-core` for raw Xray configs): VLESS (TLS, uTLS, Reality, XTLS Vision), VMess, Trojan, Hysteria2, TUIC v5, and raw Xray JSON
- OpenConnect SSL VPN (AnyConnect, Juniper, Pulse, GlobalProtect)
- WireGuard (`.conf` import and native `sing-box` endpoint)
- Shadowsocks, SOCKS5, SOCKS4, and HTTP proxies

## What it does

- Single and multi-tunnel mode. You can run more than one tunnel at a time and route individual apps through `DEFAULT`, `DIRECT`, a specific profile, or `BLOCK`. Switching the default route happens live through the Clash API without dropping connections.
- Import profiles from `.json` (sing-box, Xray, or OpenConnect backup), WireGuard `.conf`, share-link `.txt` files, clipboard (`Ctrl+V`), drag-and-drop, or subscription URLs.
- System proxy, TUN adapter, or both at the same time.
- Per-profile and per-app speed caps using a local token-bucket shaper.
- DNS-over-HTTPS, DNS-over-TLS, DNS-over-QUIC, custom DNS per app, split tunneling by domain or CIDR, and compiled `.srs` adblock lists.
- Live upload/download graphs, per-app traffic breakdown, daily history stored in SQLite, and CSV export.
- Optional Windows network diagnostics under `Settings -> Network` for PPPoE MTU issues, Wi-Fi RSC stalls, and wireless power throttling, with a restore-defaults button.

## Downloads

Installers and packages are built by GitHub Actions and attached to [Releases](../../releases):

| Platform | File |
| --- | --- |
| Windows Installer (x64) | `OpenConnectSetup-<version>-windows-x86_64.exe` |
| Windows Portable (x64) | `OpenConnect-<version>-windows-x86_64-portable.zip` |
| macOS (Apple Silicon) | `OpenConnect-<version>-macos-arm64.dmg` |
| macOS (Intel) | `OpenConnect-<version>-macos-x86_64.dmg` |
| Linux (Debian / Ubuntu) | `openconnect-client_<version>_amd64.deb` |
| Linux (AppImage / tarball) | `OpenConnect-<version>-linux-x86_64.AppImage`, `.tar.gz` |

## Build from source

Requirements:

- Rust (`rustup` / `cargo`)
- `sing-box` 1.14+ (place it in `OpenConnectClient/bin/` on Windows, or in `PATH` / `SINGBOX_BIN` on Linux and macOS)
- `openconnect` if you use OpenConnect SSL VPN profiles

### Windows

```powershell
cargo build --release --manifest-path client-rs/Cargo.toml
Copy-Item client-rs\target\release\openconnect-rs.exe OpenConnectClient\OpenConnect.exe -Force
cargo build --release --manifest-path installer-rs/Cargo.toml
```

### Linux (Ubuntu / Debian)

```bash
sudo apt-get install -y pkg-config libssl-dev libsqlite3-dev libgtk-3-dev \
  libxdo-dev libayatana-appindicator3-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev openconnect curl
cargo build --release --manifest-path client-rs/Cargo.toml
```

### macOS

```bash
brew install openconnect dylibbundler
cargo build --release --manifest-path client-rs/Cargo.toml
./packaging/macos/build-dmg.sh 0.2.0
```

## Releases

Pushing a version tag (`git tag v0.2.0 && git push origin v0.2.0`) or running the `Release Build & Package` workflow in GitHub Actions builds the Windows, macOS, and Linux packages along with `SHA256SUMS.txt`.

## License

MIT
