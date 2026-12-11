========================================================================
OpenConnect Modern VPN & Proxy Client (v0.2.0)
========================================================================

Architecture: Native Rust GUI + OpenConnect Core + sing-box + optional xray-core

------------------------------------------------------------------------
1. QUICK START
------------------------------------------------------------------------
1. Launch OpenConnect from the Start Menu or Desktop shortcut (automatically
   requests Administrator privileges on Windows for TUN routing and the
   built-in Windows Network Optimizer).
2. Add profiles via:
   - "+ IMPORT" (select or drag & drop sing-box / Xray .json, WireGuard
     .conf, backup .json, or share-link .txt files, or paste vless://,
     vmess://, trojan://, ss://, hy2://, tuic:// links / Base64)
   - "+ NEW" to configure OpenConnect, WireGuard, VLESS/Reality, VMess,
     Trojan, Hysteria2, TUIC, Shadowsocks, SOCKS5/4, HTTP, or Raw Xray JSON
   - Settings -> Subscriptions to auto-sync subscription URLs
3. Select routing mode (SYSTEM, TUN, or BOTH) and click "CONNECT".

------------------------------------------------------------------------
2. KEY FEATURES
------------------------------------------------------------------------
- Protocols: OpenConnect, WireGuard, VLESS (Reality/Vision/XHTTP), VMess,
  Trojan, Hysteria2, TUIC, Shadowsocks (AEAD/2022 + plugins), SOCKS5/4,
  HTTP, and Raw Xray JSON (1-click xray-core install in Settings -> Cores).
- Unified Multi-Mode: Connect multiple tunnels simultaneously, switch the
  default route instantaneously via Clash API, and assign individual apps
  directly from the inline ROUTE dropdown or Settings -> Routing Matrix.
- Windows Network Optimizer (opt-in in Settings -> Network):
  Probes ISP Path MTU blackholes, clamps adapter MTU persistently when
  needed, disables Wi-Fi RSC (leaving wired Ethernet untouched), enables
  TCP PMTUD black-hole detection, optimizes wireless power mode, and
  blocks browser QUIC on TCP proxies to prevent UDP-over-TCP slowdowns.
- DNS presets (DoH/DoT/DoQ), Split Tunneling, compiled binary .srs Adblock,
  Per-App & Profile Speed Caps, SQLite traffic history, and System Tray.

------------------------------------------------------------------------
3. DATA LOCATION
------------------------------------------------------------------------
Installed builds store profiles, settings, blocklists, and history in:
  %LOCALAPPDATA%\openconnect-rs
========================================================================
