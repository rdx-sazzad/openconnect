use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::adblock::{self, AdblockEngine};
use crate::engine::{Engine, EngineEvent};
use crate::policy::{
    AdblockLevel, AppPolicy, AppRouteAction, BandwidthLimit, DefaultRoute, DnsMode, DnsProtocol,
    ProfileAdblockConfig, ProfileDnsConfig, RoutingPolicy, SplitMode, normalize_app_key,
};
use crate::profiles::{Profile, ProtocolMode};
use crate::shaper::{ShaperRouteTarget, ShaperRuleSpec};
use crate::store::RoutingMode;
use crate::v2ray::{MuxConfig, TlsConfig, TransportConfig, TransportKind};

pub fn set_system_proxy(enable: bool, server: &str) {
    if enable {
        crate::store::mark_system_proxy_active();
    } else {
        crate::store::clear_system_proxy_active();
    }
    crate::platform::set_system_proxy(enable, server);
}

#[derive(Clone, Debug)]
pub struct RouterBackendEntry {
    pub name: String,
    pub profile: Profile,
    pub oc_dev: Option<String>,
    pub oc_iface: Option<String>,
    pub oc_bind_ip: Option<IpAddr>,
    pub xray_socks_port: Option<u16>,
}

#[derive(Clone, Copy)]
pub struct RouterOptions<'a> {
    pub local_proxy_port: u16,
    pub allow_lan_proxy: bool,
    pub block_quic_on_cap: bool,
    pub block_quic_on_tcp: bool,
    pub multi_mode: bool,
    pub routing_policy: Option<&'a RoutingPolicy>,
}

impl<'a> Default for RouterOptions<'a> {
    fn default() -> Self {
        Self {
            local_proxy_port: 10890,
            allow_lan_proxy: false,
            block_quic_on_cap: true,
            block_quic_on_tcp: true,
            multi_mode: false,
            routing_policy: None,
        }
    }
}

pub struct GeneratedRouterPlan {
    pub config_path: PathBuf,
    pub clash_api_port: u16,
    pub mixed_port: u16,
    pub shaper_rules: Vec<ShaperRuleSpec>,
    pub outbound_to_profile: HashMap<String, String>,
    pub profile_to_outbound: HashMap<String, String>,
    pub uses_default_selector: bool,
}

pub fn allocate_loopback_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("cannot allocate local loopback port: {e}"))?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

fn allocate_preferred_port(preferred: u16) -> Result<u16, String> {
    if preferred > 0 && TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return Ok(preferred);
    }
    allocate_loopback_port()
}

fn build_dns_server_json(
    tag: &str,
    dns_cfg: &ProfileDnsConfig,
    fallback_wg_dns: &str,
    detour_tag: Option<&str>,
    bootstrap_tag: &str,
) -> Value {
    if dns_cfg.mode == DnsMode::System {
        return json!({
            "tag": tag,
            "type": "local"
        });
    }

    let resolved = dns_cfg.resolve(fallback_wg_dns);
    let mut obj = match resolved.protocol {
        DnsProtocol::DoH => {
            let server_host = if !resolved.host.is_empty() {
                resolved.host.clone()
            } else {
                resolved.primary_ip.clone()
            };
            let mut o = json!({
                "tag": tag,
                "type": "https",
                "server": server_host,
                "path": if resolved.doh_path.is_empty() { "/dns-query" } else { &resolved.doh_path }
            });
            if server_host.parse::<IpAddr>().is_err() {
                o["domain_resolver"] = json!(bootstrap_tag);
            }
            o
        }
        DnsProtocol::DoT => {
            let server_host = if !resolved.host.is_empty() {
                resolved.host.clone()
            } else {
                resolved.primary_ip.clone()
            };
            let mut o = json!({
                "tag": tag,
                "type": "tls",
                "server": server_host,
                "server_port": 853
            });
            if server_host.parse::<IpAddr>().is_err() {
                o["domain_resolver"] = json!(bootstrap_tag);
            }
            o
        }
        DnsProtocol::DoQ => {
            let server_host = if !resolved.host.is_empty() {
                resolved.host.clone()
            } else {
                resolved.primary_ip.clone()
            };
            let mut o = json!({
                "tag": tag,
                "type": "quic",
                "server": server_host,
                "server_port": 853
            });
            if server_host.parse::<IpAddr>().is_err() {
                o["domain_resolver"] = json!(bootstrap_tag);
            }
            o
        }
        DnsProtocol::Tcp => {
            let ip = if !resolved.primary_ip.is_empty() {
                resolved.primary_ip
            } else {
                "1.1.1.1".to_string()
            };
            let mut o = json!({
                "tag": tag,
                "type": "tcp",
                "server": ip,
                "server_port": 53
            });
            if ip.parse::<IpAddr>().is_err() {
                o["domain_resolver"] = json!(bootstrap_tag);
            }
            o
        }
        DnsProtocol::Udp => {
            let ip = if !resolved.primary_ip.is_empty() {
                resolved.primary_ip
            } else {
                "1.1.1.1".to_string()
            };
            let mut o = json!({
                "tag": tag,
                "type": "udp",
                "server": ip,
                "server_port": 53
            });
            if ip.parse::<IpAddr>().is_err() {
                o["domain_resolver"] = json!(bootstrap_tag);
            }
            o
        }
    };

    if let Some(detour) = detour_tag {
        obj["detour"] = json!(detour);
    }
    obj
}

fn build_singbox_tls_json(
    tls: &TlsConfig,
    fallback_sni: &str,
    force_enabled: bool,
    allow_utls: bool,
) -> Option<Value> {
    if !force_enabled && !tls.enabled && !(allow_utls && tls.reality_enabled) {
        return None;
    }
    let sni = if !tls.server_name.trim().is_empty() {
        tls.server_name.trim()
    } else {
        fallback_sni.trim()
    };
    let mut obj = json!({
        "enabled": true,
        "insecure": tls.insecure
    });
    if !sni.is_empty() {
        obj["server_name"] = json!(sni);
    }
    let alpns: Vec<String> = tls
        .alpn
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !alpns.is_empty() {
        obj["alpn"] = json!(alpns);
    }
    if allow_utls && tls.reality_enabled {
        let fp = if tls.utls_fingerprint.trim().is_empty() {
            "chrome"
        } else {
            tls.utls_fingerprint.trim()
        };
        obj["utls"] = json!({
            "enabled": true,
            "fingerprint": fp
        });
        obj["reality"] = json!({
            "enabled": true,
            "public_key": tls.reality_public_key.trim(),
            "short_id": tls.reality_short_id.trim()
        });
    } else if allow_utls && !tls.utls_fingerprint.trim().is_empty() {
        obj["utls"] = json!({
            "enabled": true,
            "fingerprint": tls.utls_fingerprint.trim()
        });
    }
    Some(obj)
}

fn build_singbox_transport_json(tr: &TransportConfig) -> Option<Value> {
    match tr.kind {
        TransportKind::Tcp | TransportKind::Xhttp => None,
        TransportKind::Ws => {
            let mut obj = json!({
                "type": "ws",
                "path": if tr.path.trim().is_empty() { "/" } else { tr.path.trim() }
            });
            if !tr.host.trim().is_empty() {
                obj["headers"] = json!({ "Host": tr.host.trim() });
            }
            if tr.max_early_data > 0 {
                obj["max_early_data"] = json!(tr.max_early_data);
                obj["early_data_header_name"] = json!(if tr.early_data_header.trim().is_empty() {
                    "Sec-WebSocket-Protocol"
                } else {
                    tr.early_data_header.trim()
                });
            }
            Some(obj)
        }
        TransportKind::Grpc => Some(json!({
            "type": "grpc",
            "service_name": tr.service_name.trim()
        })),
        TransportKind::HttpUpgrade => {
            let mut obj = json!({
                "type": "httpupgrade",
                "path": if tr.path.trim().is_empty() { "/" } else { tr.path.trim() }
            });
            if !tr.host.trim().is_empty() {
                obj["host"] = json!(tr.host.trim());
            }
            Some(obj)
        }
        TransportKind::Http => {
            let mut obj = json!({
                "type": "http",
                "path": if tr.path.trim().is_empty() { "/" } else { tr.path.trim() }
            });
            if !tr.host.trim().is_empty() {
                obj["host"] = json!([tr.host.trim()]);
            }
            Some(obj)
        }
    }
}

fn build_singbox_mux_json(mux: &MuxConfig) -> Option<Value> {
    if !mux.enabled {
        return None;
    }
    Some(json!({
        "enabled": true,
        "protocol": if mux.protocol.trim().is_empty() { "h2mux" } else { mux.protocol.trim() },
        "max_connections": mux.max_connections.max(1),
        "padding": mux.padding
    }))
}

fn backend_tag_for(idx: usize, profile: &Profile) -> String {
    match profile.protocol {
        ProtocolMode::WireGuard => format!("wg-ep-{idx}"),
        _ => format!("backend-{idx}"),
    }
}

/// Route shaped TCP streams back into `sing-box` via `prof-hop-<i>` so `sing-box` handles
/// encrypted DNS resolution and outbound interface binding cleanly (preventing OS DNS leaks
/// on OpenConnect profiles!). Falls back to direct `OpenConnectIface` only if `oc_dev` is absent.
fn build_profile_shaper_target(entry: &RouterBackendEntry, hop_port: Option<u16>) -> ShaperRouteTarget {
    if let Some(port) = hop_port {
        let oc_missing_dev = entry.profile.protocol == ProtocolMode::OpenConnect
            && entry.oc_dev.as_deref().map(str::trim).unwrap_or("").is_empty()
            && entry.oc_bind_ip.is_none()
            && entry.oc_iface.is_some();
        if !oc_missing_dev {
            return ShaperRouteTarget::Socks5Upstream {
                addr: format!("127.0.0.1:{port}"),
                user: String::new(),
                pass: String::new(),
                iface: None,
                bind_ip: None,
            };
        }
    }
    if entry.profile.protocol == ProtocolMode::OpenConnect {
        if let Some(ref iface) = entry.oc_iface {
            return ShaperRouteTarget::OpenConnectIface {
                iface: iface.clone(),
                bind_ip: entry.oc_bind_ip,
            };
        }
        if let Some(ip) = entry.oc_bind_ip {
            return ShaperRouteTarget::Direct {
                iface: None,
                bind_ip: Some(ip),
            };
        }
    }
    ShaperRouteTarget::Direct {
        iface: None,
        bind_ip: None,
    }
}

/// Backwards-compatible wrapper using default `RouterOptions`.
pub fn build_master_singbox_config(
    entries: &[RouterBackendEntry],
    primary_name: &str,
    routing: RoutingMode,
    shaper_port: u16,
    global_rules: &BTreeMap<String, AppPolicy>,
    adblock_engine: &AdblockEngine,
    data_dir: &Path,
) -> Result<GeneratedRouterPlan, String> {
    build_master_singbox_config_ex(
        entries,
        primary_name,
        routing,
        shaper_port,
        global_rules,
        adblock_engine,
        data_dir,
        RouterOptions::default(),
    )
}

/// Build a validated `sing-box` v1.14+ configuration orchestrating 1..N active profiles
/// (OpenConnect, WireGuard, VLESS/Reality/Vision, VMess, Trojan, Hysteria2, TUIC, Shadowsocks,
/// SOCKS5/4, HTTP, and Xray-core sidecar), Clash API selector hot-switching, DNS leak protection,
/// compiled binary `.srs` adblock & geo rule-sets, split tunneling, and shaper speed caps.
#[allow(clippy::too_many_arguments)]
pub fn build_master_singbox_config_ex(
    entries: &[RouterBackendEntry],
    primary_name: &str,
    routing: RoutingMode,
    shaper_port: u16,
    global_rules: &BTreeMap<String, AppPolicy>,
    adblock_engine: &AdblockEngine,
    data_dir: &Path,
    opts: RouterOptions<'_>,
) -> Result<GeneratedRouterPlan, String> {
    if entries.is_empty() {
        return Err("no active profiles to route".to_string());
    }
    let primary_idx = entries
        .iter()
        .position(|e| e.name == primary_name)
        .unwrap_or(0);
    let primary = &entries[primary_idx];

    let clash_api_port = allocate_loopback_port()?;
    let mixed_port = allocate_preferred_port(opts.local_proxy_port)?;
    let direct_hop_port = allocate_loopback_port()?;

    let tun_mtu = if primary.profile.protocol == ProtocolMode::WireGuard && primary.profile.wg_mtu > 0
    {
        primary.profile.wg_mtu.min(1400)
    } else {
        1400
    };
    #[cfg(windows)]
    let mut tun_inbound = json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "OpenConnectSB",
        "address": ["172.19.0.1/30"],
        "mtu": tun_mtu,
        "auto_route": true,
        "strict_route": false,
        "stack": "gvisor"
    });
    #[cfg(target_os = "macos")]
    let mut tun_inbound = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30"],
        "mtu": tun_mtu,
        "auto_route": true,
        "strict_route": false,
        "stack": "system"
    });
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut tun_inbound = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30"],
        "mtu": tun_mtu,
        "auto_route": true,
        "strict_route": true,
        "stack": "system"
    });
    // Exclude private LAN & link-local subnets at the OS routing table level when LAN bypass
    // is enabled so routers, NAS/SMB, printers, AirDrop, and mDNS skip TUN overhead completely.
    if primary.profile.split_tunnel.bypass_lan {
        tun_inbound["route_exclude_address"] = json!([
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "fc00::/7",
            "fe80::/10"
        ]);
    }
    let listen_addr = if opts.allow_lan_proxy {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    // Keep `set_system_proxy: false` inside sing-box so it does not write `http://` prefix or
    // region-specific ProxyOverride lists; orchestrator manages Windows system proxy cleanly.
    let sys_inbound = json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen_addr,
        "listen_port": mixed_port,
        "set_system_proxy": false
    });

    let mut inbounds = match routing {
        RoutingMode::Tun => vec![tun_inbound],
        RoutingMode::System => vec![sys_inbound],
        RoutingMode::Both => vec![tun_inbound, sys_inbound],
    };

    inbounds.push(json!({
        "type": "socks",
        "tag": "prof-hop-direct",
        "listen": "127.0.0.1",
        "listen_port": direct_hop_port
    }));

    let mut endpoints: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut shaper_rules: Vec<ShaperRuleSpec> = Vec::new();
    let mut outbound_to_profile: HashMap<String, String> = HashMap::new();
    let mut profile_to_outbound: HashMap<String, String> = HashMap::new();
    let mut selector_members: Vec<String> = Vec::new();
    let mut hop_ports: Vec<u16> = Vec::with_capacity(entries.len());
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    // Internal direct hop rule FIRST so traffic from ShaperRouter to direct-hop never loops.
    route_rules.push(json!({
        "inbound": ["prof-hop-direct"],
        "outbound": "direct"
    }));

    let direct_target = ShaperRouteTarget::Socks5Upstream {
        addr: format!("127.0.0.1:{direct_hop_port}"),
        user: String::new(),
        pass: String::new(),
        iface: None,
        bind_ip: None,
    };

    shaper_rules.push(ShaperRuleSpec {
        key: "default".to_string(),
        profile_name: primary.name.clone(),
        app_name: None,
        target: direct_target.clone(),
        bandwidth: BandwidthLimit::default(),
        adblock_config: None,
        app_adblock_override: None,
    });

    for (idx, entry) in entries.iter().enumerate() {
        let p = &entry.profile;
        let b_tag = backend_tag_for(idx, p);
        let hop_port = allocate_loopback_port()?;
        hop_ports.push(hop_port);

        inbounds.push(json!({
            "type": "socks",
            "tag": format!("prof-hop-{idx}"),
            "listen": "127.0.0.1",
            "listen_port": hop_port
        }));

        if let Some(xray_port) = entry.xray_socks_port {
            outbounds.push(json!({
                "type": "socks",
                "tag": b_tag,
                "server": "127.0.0.1",
                "server_port": xray_port,
                "version": "5"
            }));
        } else {
            match p.protocol {
                ProtocolMode::WireGuard => {
                    let mut peer = json!({
                        "address": p.server,
                        "port": if p.port > 0 { p.port } else { 51820 },
                        "public_key": p.wg_peer_public_key,
                        "allowed_ips": if p.wg_allowed_ips.trim().is_empty() {
                            vec!["0.0.0.0/0".to_string()]
                        } else {
                            p.wg_allowed_ips
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                        }
                    });
                    if !p.wg_preshared_key.trim().is_empty() {
                        peer["pre_shared_key"] = json!(p.wg_preshared_key);
                    }
                    let local_addrs: Vec<String> = if p.wg_address.trim().is_empty() {
                        vec!["10.0.0.2/32".to_string()]
                    } else {
                        p.wg_address
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    };
                    endpoints.push(json!({
                        "type": "wireguard",
                        "tag": b_tag,
                        "address": local_addrs,
                        "private_key": p.wg_private_key,
                        "peers": [peer],
                        "mtu": if p.wg_mtu > 0 { p.wg_mtu } else { 1420 }
                    }));
                }
                ProtocolMode::Vless => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "vless",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 443 },
                        "uuid": v2.uuid.trim()
                    });
                    let norm_flow = match v2.flow.trim() {
                        "xtls-rprx-vision-udp443" => "xtls-rprx-vision",
                        other => other,
                    };
                    if !norm_flow.is_empty() {
                        obj["flow"] = json!(norm_flow);
                    }
                    let pe = v2.packet_encoding.trim();
                    if !pe.is_empty() && !pe.eq_ignore_ascii_case("none") {
                        obj["packet_encoding"] = json!(pe);
                    }
                    if let Some(tls) = build_singbox_tls_json(&v2.tls, &p.server, false, true) {
                        obj["tls"] = tls;
                    }
                    if let Some(tr) = build_singbox_transport_json(&v2.transport) {
                        obj["transport"] = tr;
                    }
                    if norm_flow.is_empty() {
                        if let Some(mux) = build_singbox_mux_json(&v2.mux) {
                            obj["multiplex"] = mux;
                        }
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Vmess => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "vmess",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 443 },
                        "uuid": v2.uuid.trim(),
                        "security": if v2.security.trim().is_empty() { "auto" } else { v2.security.trim() },
                        "alter_id": v2.alter_id
                    });
                    if let Some(tls) = build_singbox_tls_json(&v2.tls, &p.server, false, true) {
                        obj["tls"] = tls;
                    }
                    if let Some(tr) = build_singbox_transport_json(&v2.transport) {
                        obj["transport"] = tr;
                    }
                    if let Some(mux) = build_singbox_mux_json(&v2.mux) {
                        obj["multiplex"] = mux;
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Trojan => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "trojan",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 443 },
                        "password": p.password
                    });
                    if let Some(tls) = build_singbox_tls_json(&v2.tls, &p.server, true, true) {
                        obj["tls"] = tls;
                    }
                    if let Some(tr) = build_singbox_transport_json(&v2.transport) {
                        obj["transport"] = tr;
                    }
                    if let Some(mux) = build_singbox_mux_json(&v2.mux) {
                        obj["multiplex"] = mux;
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Hysteria2 => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "hysteria2",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 443 },
                        "password": p.password
                    });
                    if v2.hy2_up_mbps > 0 {
                        obj["up_mbps"] = json!(v2.hy2_up_mbps);
                    }
                    if v2.hy2_down_mbps > 0 {
                        obj["down_mbps"] = json!(v2.hy2_down_mbps);
                    }
                    if !v2.hy2_obfs.trim().is_empty() {
                        obj["obfs"] = json!({
                            "type": v2.hy2_obfs.trim(),
                            "password": v2.hy2_obfs_password
                        });
                    }
                    if let Some(tls) = build_singbox_tls_json(&v2.tls, &p.server, true, false) {
                        obj["tls"] = tls;
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Tuic => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "tuic",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 443 },
                        "uuid": v2.uuid.trim(),
                        "password": p.password,
                        "congestion_control": if v2.tuic_congestion.trim().is_empty() { "bbr" } else { v2.tuic_congestion.trim() },
                        "udp_relay_mode": if v2.tuic_udp_relay_mode.trim().is_empty() { "native" } else { v2.tuic_udp_relay_mode.trim() },
                        "zero_rtt_handshake": v2.tuic_zero_rtt
                    });
                    if let Some(tls) = build_singbox_tls_json(&v2.tls, &p.server, true, false) {
                        obj["tls"] = tls;
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Shadowsocks => {
                    let v2 = &p.v2ray;
                    let mut obj = json!({
                        "type": "shadowsocks",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 8388 },
                        "method": if !p.ss_cipher.is_empty() { &p.ss_cipher } else { "chacha20-ietf-poly1305" },
                        "password": p.password
                    });
                    let ss_plugin = match v2.ss_plugin.trim() {
                        "simple-obfs" => "obfs-local",
                        other => other,
                    };
                    if !ss_plugin.is_empty() {
                        obj["plugin"] = json!(ss_plugin);
                        if !v2.ss_plugin_opts.trim().is_empty() {
                            obj["plugin_opts"] = json!(v2.ss_plugin_opts.trim());
                        }
                    }
                    if let Some(mux) = build_singbox_mux_json(&v2.mux) {
                        obj["multiplex"] = mux;
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Socks5 => {
                    let mut obj = json!({
                        "type": "socks",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 1080 },
                        "version": "5"
                    });
                    if !p.user.is_empty() {
                        obj["username"] = json!(p.user);
                    }
                    if !p.password.is_empty() {
                        obj["password"] = json!(p.password);
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::Socks4 => {
                    outbounds.push(json!({
                        "type": "socks",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 1080 },
                        "version": "4"
                    }));
                }
                ProtocolMode::Http => {
                    let mut obj = json!({
                        "type": "http",
                        "tag": b_tag,
                        "server": p.server,
                        "server_port": if p.port > 0 { p.port } else { 8080 }
                    });
                    if !p.user.is_empty() {
                        obj["username"] = json!(p.user);
                    }
                    if !p.password.is_empty() {
                        obj["password"] = json!(p.password);
                    }
                    outbounds.push(obj);
                }
                ProtocolMode::XrayRaw => {
                    return Err(format!(
                        "profile '{}' requires xray-core sidecar binary (install it from Settings -> Cores)",
                        entry.name
                    ));
                }
                ProtocolMode::OpenConnect => {
                    let has_dev = entry
                        .oc_dev
                        .as_deref()
                        .map(|d| !d.trim().is_empty())
                        .unwrap_or(false);
                    if has_dev || entry.oc_bind_ip.is_some() {
                        let mut obj = json!({
                            "type": "direct",
                            "tag": b_tag,
                        });
                        if let Some(ref dev) = entry.oc_dev {
                            let dev = dev.trim();
                            if !dev.is_empty() {
                                obj["bind_interface"] = json!(dev);
                            }
                        }
                        if let Some(ip) = entry.oc_bind_ip {
                            if ip.is_ipv4() {
                                obj["inet4_bind_address"] = json!(ip.to_string());
                            } else {
                                obj["inet6_bind_address"] = json!(ip.to_string());
                            }
                        }
                        outbounds.push(obj);
                    } else {
                        let oc_key = format!("oc-bridge:{idx}");
                        let oc_target = if let Some(ref iface) = entry.oc_iface {
                            ShaperRouteTarget::OpenConnectIface {
                                iface: iface.clone(),
                                bind_ip: entry.oc_bind_ip,
                            }
                        } else {
                            ShaperRouteTarget::Direct {
                                iface: None,
                                bind_ip: entry.oc_bind_ip,
                            }
                        };
                        shaper_rules.push(ShaperRuleSpec {
                            key: oc_key.clone(),
                            profile_name: entry.name.clone(),
                            app_name: None,
                            target: oc_target,
                            bandwidth: BandwidthLimit::default(),
                            adblock_config: Some(p.adblock.clone()),
                            app_adblock_override: None,
                        });
                        outbounds.push(json!({
                            "type": "socks",
                            "tag": b_tag,
                            "server": "127.0.0.1",
                            "server_port": shaper_port,
                            "version": "5",
                            "username": oc_key,
                            "password": "x"
                        }));
                    }
                }
            }
        }
        outbound_to_profile.insert(b_tag.clone(), entry.name.clone());
        profile_to_outbound.insert(entry.name.clone(), b_tag.clone());
        selector_members.push(b_tag.clone());

        // Route prof-hop-<i> directly to this backend before process_name bypass matches OpenConnect.exe.
        route_rules.push(json!({
            "inbound": [format!("prof-hop-{idx}")],
            "outbound": b_tag
        }));

        // Register profile default shaper slot if active or needed later for live Session cap changes.
        let prof_key = format!("prof:{idx}");
        let prof_target = build_profile_shaper_target(entry, Some(hop_port));
        shaper_rules.push(ShaperRuleSpec {
            key: prof_key.clone(),
            profile_name: entry.name.clone(),
            app_name: None,
            target: prof_target,
            bandwidth: p.default_bandwidth.clone(),
            adblock_config: Some(p.adblock.clone()),
            app_adblock_override: None,
        });
        let prof_shaper_tag = format!("shaper-prof-{idx}");
        outbound_to_profile.insert(prof_shaper_tag.clone(), entry.name.clone());
        outbounds.push(json!({
            "type": "socks",
            "tag": prof_shaper_tag,
            "server": "127.0.0.1",
            "server_port": shaper_port,
            "version": "5",
            "username": prof_key,
            "password": "x"
        }));
    }

    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));
    selector_members.push("direct".to_string());

    // Prevent local OpenConnect binaries, sing-box, and xray itself from routing recursively through TUN.
    route_rules.push(json!({
        "process_name": [
            "OpenConnect.exe",
            "openconnect-rs.exe",
            "openconnect_core.exe",
            "sing-box.exe",
            "xray.exe",
            "openconnect",
            "sing-box",
            "xray"
        ],
        "outbound": "direct"
    }));

    // Collect merged per-app rules (unified RoutingPolicy in Multi Mode, or profile/global in Single Mode).
    let mut app_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(rp) = opts.routing_policy.filter(|_| opts.multi_mode) {
        for k in rp.app_rules.keys() {
            app_keys.insert(normalize_app_key(k));
        }
    } else {
        for k in global_rules.keys() {
            app_keys.insert(normalize_app_key(k));
        }
        for entry in entries {
            for k in entry.profile.app_rules.keys() {
                app_keys.insert(normalize_app_key(k));
            }
        }
    }

    let mut blocked_apps: Vec<String> = Vec::new();
    let mut no_ad_app_rules: Vec<Value> = Vec::new();
    let mut force_ad_apps: Vec<String> = Vec::new();
    let mut adblock_scoped_apps: Vec<String> = Vec::new();
    let mut dns_servers: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();

    let bootstrap_ip = if primary.profile.dns.bootstrap.trim().parse::<IpAddr>().is_ok() {
        primary.profile.dns.bootstrap.trim()
    } else {
        "1.1.1.1"
    };
    dns_servers.push(json!({
        "tag": "dns-direct",
        "type": "udp",
        "server": bootstrap_ip,
        "server_port": 53
    }));
    dns_servers.push(json!({
        "tag": "dns-local",
        "type": "local"
    }));

    let primary_backend_tag = backend_tag_for(primary_idx, &primary.profile);
    let primary_dns_tag = format!("dns-vpn-{primary_idx}");
    for (idx, entry) in entries.iter().enumerate() {
        let b_tag = backend_tag_for(idx, &entry.profile);
        let detour_vpn_dns =
            if entry.profile.dns.prevent_leaks && entry.profile.dns.mode != DnsMode::System {
                Some(b_tag.as_str())
            } else {
                None
            };
        let mut dns_cfg = entry.profile.dns.clone();
        // TCP-only outbounds (HTTP/SOCKS4) cannot carry UDP/DoQ DNS packets; use TCP DNS over them.
        if detour_vpn_dns.is_some()
            && matches!(entry.profile.protocol, ProtocolMode::Http | ProtocolMode::Socks4)
            && matches!(
                dns_cfg.resolve(&entry.profile.wg_dns).protocol,
                DnsProtocol::Udp | DnsProtocol::DoQ
            )
        {
            if dns_cfg.mode == DnsMode::Auto {
                dns_cfg.mode = DnsMode::Custom;
                dns_cfg.primary = "1.1.1.1".to_string();
            }
            dns_cfg.protocol = DnsProtocol::Tcp;
        }
        dns_servers.push(build_dns_server_json(
            &format!("dns-vpn-{idx}"),
            &dns_cfg,
            &entry.profile.wg_dns,
            detour_vpn_dns,
            "dns-direct",
        ));
    }

    let unified_default_direct = opts
        .routing_policy
        .filter(|_| opts.multi_mode)
        .is_some_and(|rp| rp.default_route == DefaultRoute::Direct);

    // Build per-app route & DNS entries.
    let mut app_route_rules: Vec<Value> = Vec::new();
    let mut direct_dns_apps: Vec<String> = Vec::new();
    let mut app_counter = 0usize;
    let primary_adblock_active = !adblock_engine.is_paused()
        && primary.profile.adblock.enabled
        && primary.profile.adblock.level != AdblockLevel::Off;

    for exe_key in app_keys {
        let (pol, default_target_idx) = if let Some(rp) = opts.routing_policy.filter(|_| opts.multi_mode) {
            let Some(p) = rp.get(&exe_key).filter(|p| !p.is_noop()).cloned() else {
                continue;
            };
            if p.route == AppRouteAction::Block {
                blocked_apps.push(exe_key);
                continue;
            }
            (p, primary_idx)
        } else {
            let p_pol = primary
                .profile
                .get_app_policy(&exe_key)
                .filter(|p| !p.is_noop())
                .cloned();
            let sec_pols: Vec<(usize, AppPolicy)> = entries
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != primary_idx)
                .filter_map(|(i, e)| {
                    e.profile
                        .get_app_policy(&exe_key)
                        .filter(|p| !p.is_noop())
                        .map(|p| (i, p.clone()))
                })
                .collect();
            let g_pol = global_rules
                .get(&exe_key)
                .or_else(|| {
                    global_rules
                        .iter()
                        .find(|(k, _)| normalize_app_key(k) == exe_key)
                        .map(|(_, v)| v)
                })
                .filter(|p| !p.is_noop())
                .cloned();

            if p_pol.as_ref().is_some_and(|p| p.route == AppRouteAction::Block)
                || sec_pols.iter().any(|(_, p)| p.route == AppRouteAction::Block)
                || g_pol.as_ref().is_some_and(|p| p.route == AppRouteAction::Block)
            {
                blocked_apps.push(exe_key);
                continue;
            }

            let global_active_vpn = g_pol.as_ref().filter(|p| p.route == AppRouteAction::Vpn).and_then(|gp| {
                gp.target_profile
                    .as_deref()
                    .filter(|tp| !tp.is_empty())
                    .and_then(|tp| entries.iter().position(|e| e.name == tp))
                    .map(|idx| (gp.clone(), idx))
            });

            if let Some(pair) = global_active_vpn {
                pair
            } else if let Some(pp) = p_pol.as_ref().filter(|p| p.route == AppRouteAction::Vpn) {
                (pp.clone(), primary_idx)
            } else if let Some((s_idx, s_pol)) = sec_pols.iter().find(|(_, p)| p.route == AppRouteAction::Vpn) {
                (s_pol.clone(), *s_idx)
            } else if let Some(gp) = g_pol
                .as_ref()
                .filter(|p| p.route == AppRouteAction::Vpn && p_pol.as_ref().is_none_or(|pp| pp.route != AppRouteAction::Direct))
            {
                (gp.clone(), primary_idx)
            } else if let Some(pp) = p_pol {
                (pp, primary_idx)
            } else if let Some((s_idx, s_pol)) = sec_pols.into_iter().next() {
                (s_pol, s_idx)
            } else if let Some(gp) = g_pol {
                (gp, primary_idx)
            } else {
                continue;
            }
        };

        if pol.is_noop() {
            continue;
        }
        if pol.route == AppRouteAction::Block {
            blocked_apps.push(exe_key);
            continue;
        }

        // Resolve target profile index (handles Multi-Profile per-app assignment!)
        let explicit_target = pol
            .target_profile
            .as_deref()
            .map(str::trim)
            .filter(|tp| !tp.is_empty());
        let matched_target_idx =
            explicit_target.and_then(|tp| entries.iter().position(|e| e.name == tp));

        // If the app explicitly targets an offline profile in unified Multi Mode, fall back cleanly to default route.
        let target_idx = matched_target_idx.unwrap_or(default_target_idx);
        let target_entry = &entries[target_idx];
        let target_backend = backend_tag_for(target_idx, &target_entry.profile);

        let is_direct = match pol.route {
            AppRouteAction::Direct => true,
            AppRouteAction::Vpn => {
                if opts.multi_mode && explicit_target.is_some() && matched_target_idx.is_none() {
                    unified_default_direct
                } else {
                    false
                }
            }
            AppRouteAction::Default => {
                explicit_target.is_none()
                    && (unified_default_direct
                        || target_entry.profile.app_default_off
                        || target_entry.profile.split_tunnel.mode == SplitMode::OnlySelected)
            }
            AppRouteAction::Block => continue,
        };

        let combined_bw = if is_direct {
            pol.bandwidth.clone()
        } else {
            target_entry.profile.default_bandwidth.tighter_of(&pol.bandwidth)
        };

        let needs_shaper = combined_bw.is_active() || pol.adblock_override.is_some();
        let chosen_outbound = if needs_shaper {
            let rule_key = format!("app:{app_counter}:{exe_key}");
            let out_tag = format!("shaper-app-{app_counter}");
            app_counter += 1;

            let shaper_target = if is_direct {
                direct_target.clone()
            } else {
                build_profile_shaper_target(target_entry, Some(hop_ports[target_idx]))
            };

            shaper_rules.push(ShaperRuleSpec {
                key: rule_key.clone(),
                profile_name: target_entry.name.clone(),
                app_name: Some(exe_key.clone()),
                target: shaper_target,
                bandwidth: combined_bw.clone(),
                adblock_config: Some(target_entry.profile.adblock.clone()),
                app_adblock_override: pol.adblock_override,
            });
            outbound_to_profile.insert(out_tag.clone(), target_entry.name.clone());
            outbounds.push(json!({
                "type": "socks",
                "tag": out_tag,
                "server": "127.0.0.1",
                "server_port": shaper_port,
                "version": "5",
                "username": rule_key,
                "password": "x"
            }));
            out_tag
        } else if is_direct {
            "direct".to_string()
        } else {
            target_backend.clone()
        };

        let custom_dns_trimmed = pol
            .custom_dns
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty());
        if let Some(d) = custom_dns_trimmed {
            let d_tag = format!("dns-app-{app_counter}");
            app_counter += 1;
            let mut srv = if d.starts_with("https://") {
                build_dns_server_json(
                    &d_tag,
                    &ProfileDnsConfig {
                        mode: DnsMode::Custom,
                        protocol: DnsProtocol::DoH,
                        doh_url: d.to_string(),
                        ..Default::default()
                    },
                    "",
                    if is_direct { None } else { Some(target_backend.as_str()) },
                    "dns-direct",
                )
            } else if d.starts_with("tls://") || d.starts_with("quic://") {
                let proto = if d.starts_with("quic://") {
                    DnsProtocol::DoQ
                } else {
                    DnsProtocol::DoT
                };
                build_dns_server_json(
                    &d_tag,
                    &ProfileDnsConfig {
                        mode: DnsMode::Custom,
                        protocol: proto,
                        doh_url: d.to_string(),
                        ..Default::default()
                    },
                    "",
                    if is_direct { None } else { Some(target_backend.as_str()) },
                    "dns-direct",
                )
            } else {
                let mut o = json!({
                    "tag": d_tag,
                    "type": "udp",
                    "server": d,
                    "server_port": 53
                });
                if d.parse::<IpAddr>().is_err() {
                    o["domain_resolver"] = json!("dns-direct");
                }
                o
            };
            if !is_direct && srv.get("detour").is_none() {
                srv["detour"] = json!(target_backend);
            }
            dns_servers.push(srv);
            let mut rule = json!({
                "process_name": [exe_key],
                "server": d_tag
            });
            if pol.force_ipv4 {
                rule["strategy"] = json!("ipv4_only");
            }
            dns_rules.push(rule);
        } else if is_direct && primary.profile.dns.bypass_domains_use_direct_dns {
            if pol.force_ipv4 {
                dns_rules.push(json!({
                    "process_name": [exe_key],
                    "strategy": "ipv4_only",
                    "server": "dns-direct"
                }));
            } else {
                direct_dns_apps.push(exe_key.clone());
            }
        } else if !is_direct
            && (target_idx != primary_idx
                || pol.force_ipv4
                || primary.profile.app_default_off
                || unified_default_direct)
        {
            let mut rule = json!({
                "process_name": [exe_key],
                "server": format!("dns-vpn-{target_idx}")
            });
            if pol.force_ipv4 {
                rule["strategy"] = json!("ipv4_only");
            }
            dns_rules.push(rule);
        } else if pol.force_ipv4 {
            dns_rules.push(json!({
                "process_name": [exe_key],
                "strategy": "ipv4_only",
                "server": primary_dns_tag
            }));
        }

        let target_rules_vec = if pol.adblock_override == Some(false) {
            &mut no_ad_app_rules
        } else {
            if pol.adblock_override == Some(true) {
                force_ad_apps.push(exe_key.clone());
                adblock_scoped_apps.push(exe_key.clone());
            } else if !primary_adblock_active
                && !adblock_engine.is_paused()
                && !is_direct
                && target_entry.profile.adblock.enabled
                && target_entry.profile.adblock.level != AdblockLevel::Off
            {
                adblock_scoped_apps.push(exe_key.clone());
            }
            &mut app_route_rules
        };

        if needs_shaper {
            if opts.block_quic_on_cap && combined_bw.is_active() {
                target_rules_vec.push(json!({
                    "process_name": [exe_key],
                    "protocol": "quic",
                    "action": "reject"
                }));
            }
            let udp_outbound = if is_direct {
                "direct"
            } else {
                target_backend.as_str()
            };
            target_rules_vec.push(json!({
                "process_name": [exe_key],
                "network": "tcp",
                "outbound": chosen_outbound
            }));
            target_rules_vec.push(json!({
                "process_name": [exe_key],
                "network": "udp",
                "outbound": udp_outbound
            }));
        } else {
            target_rules_vec.push(json!({
                "process_name": [exe_key],
                "outbound": chosen_outbound
            }));
        }
    }

    // Adblock compiled binary `.srs` rule set if ANY active slot has Adblock enabled (unless paused).
    let mut union_suffixes: BTreeSet<String> = BTreeSet::new();
    if !adblock_engine.is_paused() {
        for entry in entries {
            let ab = &entry.profile.adblock;
            if (ab.enabled && ab.level != AdblockLevel::Off) || !ab.denylist.is_empty() {
                for s in adblock_engine.collect_singbox_suffixes(ab) {
                    union_suffixes.insert(s);
                }
            }
        }
        if union_suffixes.is_empty() && !force_ad_apps.is_empty() {
            let fallback_cfg = ProfileAdblockConfig {
                enabled: true,
                level: if primary.profile.adblock.level == AdblockLevel::Off {
                    AdblockLevel::Standard
                } else {
                    primary.profile.adblock.level
                },
                ..primary.profile.adblock.clone()
            };
            for s in adblock_engine.collect_singbox_suffixes(&fallback_cfg) {
                union_suffixes.insert(s);
            }
        }
    }
    let adblock_suffixes: Vec<String> = union_suffixes.into_iter().collect();
    let mut route_rule_sets: Vec<Value> = Vec::new();
    let has_adblock_ruleset = !adblock_suffixes.is_empty();
    if has_adblock_ruleset {
        let (rs_path, rs_fmt) = adblock::write_compiled_singbox_ruleset(&adblock_suffixes, data_dir)?;
        route_rule_sets.push(json!({
            "tag": "adblock-0",
            "type": "local",
            "format": rs_fmt,
            "path": rs_path.display().to_string()
        }));
    }

    // Geo / custom `.srs` rule-sets configured on the primary profile's Split Tunnel.
    let mut primary_geo_tags: Vec<String> = Vec::new();
    for (g_idx, raw_rs) in primary.profile.split_tunnel.geo_rulesets.iter().enumerate() {
        let trimmed = raw_rs.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tag = format!("geo-rs-{g_idx}");
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let fmt = if trimmed.ends_with(".json") { "source" } else { "binary" };
            route_rule_sets.push(json!({
                "tag": tag,
                "type": "remote",
                "format": fmt,
                "url": trimmed,
                "download_detour": "direct"
            }));
            primary_geo_tags.push(tag);
        } else {
            let p = Path::new(trimmed);
            if p.exists() {
                let fmt = if trimmed.ends_with(".json") { "source" } else { "binary" };
                route_rule_sets.push(json!({
                    "tag": tag,
                    "type": "local",
                    "format": fmt,
                    "path": p.display().to_string()
                }));
                primary_geo_tags.push(tag);
            }
        }
    }

    if !direct_dns_apps.is_empty() {
        dns_rules.push(json!({
            "process_name": direct_dns_apps,
            "server": "dns-direct"
        }));
    }
    if primary.profile.dns.bypass_domains_use_direct_dns
        && primary.profile.split_tunnel.mode == SplitMode::BypassSelected
        && !primary.profile.split_tunnel.domains.is_empty()
    {
        dns_rules.push(json!({
            "domain_suffix": primary.profile.split_tunnel.domains,
            "server": "dns-direct"
        }));
    }

    if !blocked_apps.is_empty() {
        route_rules.push(json!({
            "process_name": blocked_apps,
            "action": "reject"
        }));
    }

    // Private LAN traffic bypasses VPN even for apps with per-app NO-AD overrides.
    if primary.profile.split_tunnel.bypass_lan {
        route_rules.push(json!({
            "ip_is_private": true,
            "outbound": "direct"
        }));
    }

    // Apps explicitly exempt from Adblock match BEFORE adblock rules.
    route_rules.extend(no_ad_app_rules);

    if has_adblock_ruleset {
        if primary_adblock_active {
            dns_rules.insert(
                0,
                json!({
                    "rule_set": ["adblock-0"],
                    "action": "predefined",
                    "rcode": "NXDOMAIN"
                }),
            );
            route_rules.push(json!({
                "rule_set": ["adblock-0"],
                "action": "reject"
            }));
        } else if !adblock_scoped_apps.is_empty() {
            dns_rules.insert(
                0,
                json!({
                    "process_name": adblock_scoped_apps,
                    "rule_set": ["adblock-0"],
                    "action": "predefined",
                    "rcode": "NXDOMAIN"
                }),
            );
            route_rules.push(json!({
                "process_name": adblock_scoped_apps,
                "rule_set": ["adblock-0"],
                "action": "reject"
            }));
        }
    }

    // Per-app rules take precedence over profile-level split domain/CIDR rules.
    route_rules.extend(app_route_rules);

    // Secondary slots' SplitMode::OnlySelected domain/CIDR rules.
    for (s_idx, s_entry) in entries.iter().enumerate() {
        if s_idx == primary_idx || s_entry.profile.split_tunnel.mode != SplitMode::OnlySelected {
            continue;
        }
        let s_split = &s_entry.profile.split_tunnel;
        let s_backend = backend_tag_for(s_idx, &s_entry.profile);
        let s_has_cap = s_entry.profile.default_bandwidth.is_active();
        let s_shaper = format!("shaper-prof-{s_idx}");

        if !s_split.domains.is_empty() {
            if s_has_cap {
                if opts.block_quic_on_cap {
                    route_rules.push(json!({
                        "domain_suffix": s_split.domains,
                        "protocol": "quic",
                        "action": "reject"
                    }));
                }
                route_rules.push(json!({
                    "domain_suffix": s_split.domains,
                    "network": "tcp",
                    "outbound": s_shaper
                }));
                route_rules.push(json!({
                    "domain_suffix": s_split.domains,
                    "network": "udp",
                    "outbound": s_backend
                }));
            } else {
                route_rules.push(json!({
                    "domain_suffix": s_split.domains,
                    "outbound": s_backend
                }));
            }
        }
        if !s_split.cidrs.is_empty() {
            if s_has_cap {
                route_rules.push(json!({
                    "ip_cidr": s_split.cidrs,
                    "network": "tcp",
                    "outbound": s_shaper
                }));
                route_rules.push(json!({
                    "ip_cidr": s_split.cidrs,
                    "network": "udp",
                    "outbound": s_backend
                }));
            } else {
                route_rules.push(json!({
                    "ip_cidr": s_split.cidrs,
                    "outbound": s_backend
                }));
            }
        }
    }

    let primary_has_cap = primary.profile.default_bandwidth.is_active();
    let primary_shaper_tag = format!("shaper-prof-{primary_idx}");
    let primary_default_off = primary.profile.app_default_off || unified_default_direct;

    // Emit Clash API `default-select` selector outbound in Multi Mode so switching default tunnel
    // (or flipping Default Route <-> Direct) takes effect instantly with ZERO sing-box restart!
    let uses_default_selector = opts.multi_mode && !primary_has_cap;
    let selector_initial = if primary_default_off {
        "direct".to_string()
    } else {
        primary_backend_tag.clone()
    };
    if opts.multi_mode {
        outbounds.push(json!({
            "type": "selector",
            "tag": "default-select",
            "outbounds": selector_members,
            "default": selector_initial
        }));
    }

    let primary_is_tcp_tunnel = !matches!(
        primary.profile.protocol,
        ProtocolMode::WireGuard | ProtocolMode::Hysteria2 | ProtocolMode::Tuic
    );
    let reject_quic_for_primary =
        opts.block_quic_on_tcp && primary_is_tcp_tunnel && !primary_default_off;

    let split = &primary.profile.split_tunnel;
    let final_out = match split.mode {
        SplitMode::AllVpn => {
            if uses_default_selector {
                if reject_quic_for_primary {
                    route_rules.push(json!({
                        "protocol": "quic",
                        "action": "reject"
                    }));
                }
                "default-select".to_string()
            } else if primary_default_off {
                "direct".to_string()
            } else {
                if primary_has_cap {
                    if opts.block_quic_on_cap || reject_quic_for_primary {
                        route_rules.push(json!({
                            "protocol": "quic",
                            "action": "reject"
                        }));
                    }
                    route_rules.push(json!({
                        "network": "tcp",
                        "outbound": primary_shaper_tag
                    }));
                } else if reject_quic_for_primary {
                    route_rules.push(json!({
                        "protocol": "quic",
                        "action": "reject"
                    }));
                }
                primary_backend_tag.clone()
            }
        }
        SplitMode::BypassSelected => {
            if !split.domains.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": split.domains,
                    "outbound": "direct"
                }));
            }
            if !split.cidrs.is_empty() {
                route_rules.push(json!({
                    "ip_cidr": split.cidrs,
                    "outbound": "direct"
                }));
            }
            if !primary_geo_tags.is_empty() {
                route_rules.push(json!({
                    "rule_set": primary_geo_tags,
                    "outbound": "direct"
                }));
            }
            if uses_default_selector {
                if reject_quic_for_primary {
                    route_rules.push(json!({
                        "protocol": "quic",
                        "action": "reject"
                    }));
                }
                "default-select".to_string()
            } else if primary_default_off {
                "direct".to_string()
            } else {
                if primary_has_cap {
                    if opts.block_quic_on_cap || reject_quic_for_primary {
                        route_rules.push(json!({
                            "protocol": "quic",
                            "action": "reject"
                        }));
                    }
                    route_rules.push(json!({
                        "network": "tcp",
                        "outbound": primary_shaper_tag
                    }));
                } else if reject_quic_for_primary {
                    route_rules.push(json!({
                        "protocol": "quic",
                        "action": "reject"
                    }));
                }
                primary_backend_tag.clone()
            }
        }
        SplitMode::OnlySelected => {
            if !split.domains.is_empty() {
                if primary_has_cap {
                    if opts.block_quic_on_cap {
                        route_rules.push(json!({
                            "domain_suffix": split.domains,
                            "protocol": "quic",
                            "action": "reject"
                        }));
                    }
                    route_rules.push(json!({
                        "domain_suffix": split.domains,
                        "network": "tcp",
                        "outbound": primary_shaper_tag
                    }));
                    route_rules.push(json!({
                        "domain_suffix": split.domains,
                        "network": "udp",
                        "outbound": primary_backend_tag
                    }));
                } else {
                    route_rules.push(json!({
                        "domain_suffix": split.domains,
                        "outbound": primary_backend_tag
                    }));
                }
            }
            if !split.cidrs.is_empty() {
                if primary_has_cap {
                    route_rules.push(json!({
                        "ip_cidr": split.cidrs,
                        "network": "tcp",
                        "outbound": primary_shaper_tag
                    }));
                    route_rules.push(json!({
                        "ip_cidr": split.cidrs,
                        "network": "udp",
                        "outbound": primary_backend_tag
                    }));
                } else {
                    route_rules.push(json!({
                        "ip_cidr": split.cidrs,
                        "outbound": primary_backend_tag
                    }));
                }
            }
            if !primary_geo_tags.is_empty() {
                route_rules.push(json!({
                    "rule_set": primary_geo_tags,
                    "outbound": primary_backend_tag
                }));
            }
            "direct".to_string()
        }
    };

    let mut route_obj = json!({
        "rules": route_rules,
        "final": final_out,
        "auto_detect_interface": true,
        "default_domain_resolver": "dns-direct"
    });
    if !route_rule_sets.is_empty() {
        route_obj["rule_set"] = json!(route_rule_sets);
    }

    let mut full_config = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "strategy": if primary.profile.dns.block_ipv6_leaks { "ipv4_only" } else { "prefer_ipv4" },
            "final": primary_dns_tag
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_api_port}")
            }
        }
    });
    if !endpoints.is_empty() {
        full_config["endpoints"] = json!(endpoints);
    }

    let cfg_path = data_dir.join("runtime-singbox.json");
    let s = serde_json::to_string_pretty(&full_config)
        .map_err(|e| format!("cannot serialize sing-box json: {e}"))?;
    crate::store::atomic_write_file(&cfg_path, &s)
        .map_err(|e| format!("cannot write {}: {e}", cfg_path.display()))?;

    Ok(GeneratedRouterPlan {
        config_path: cfg_path,
        clash_api_port,
        mixed_port,
        shaper_rules,
        outbound_to_profile,
        profile_to_outbound,
        uses_default_selector,
    })
}

/// Simple backwards-compatible single-profile sing-box generator.
#[allow(dead_code)]
pub fn generate_singbox_config(
    profile: &Profile,
    routing: RoutingMode,
    config_path: &Path,
) -> Result<(), String> {
    let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let adblock = AdblockEngine::new(dir.join("blocklists"));
    let plan = build_master_singbox_config(
        &[RouterBackendEntry {
            name: "default".to_string(),
            profile: profile.clone(),
            oc_dev: None,
            oc_iface: None,
            oc_bind_ip: None,
            xray_socks_port: None,
        }],
        "default",
        routing,
        19200,
        &BTreeMap::new(),
        &adblock,
        dir,
    )?;
    if plan.config_path != config_path {
        std::fs::copy(&plan.config_path, config_path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Standalone fallback proxy relay when `sing-box` binary isn't used.
/// Enforces profile default bandwidth limits cleanly.
pub fn spawn_proxy_relay(profile: Profile, routing: RoutingMode) -> Result<Engine, String> {
    let (event_tx, event_rx) = channel();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_thread = stop_flag.clone();

    let target_addr = format!("{}:{}", profile.server, profile.port);
    let is_system_mode = routing == RoutingMode::System || routing == RoutingMode::Both;
    let local_bind = "127.0.0.1:10890";

    let _ = event_tx.send(EngineEvent::Status("CONNECTING".to_string()));
    let _ = event_tx.send(EngineEvent::Log(format!(
        "testing reachability to upstream server {target_addr}..."
    )));

    let resolved: std::net::SocketAddr = target_addr
        .parse()
        .or_else(|_| {
            use std::net::ToSocketAddrs;
            target_addr.to_socket_addrs()?.next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "could not resolve host")
            })
        })
        .map_err(|e| format!("cannot resolve upstream server {target_addr}: {e}"))?;

    if let Err(e) = TcpStream::connect_timeout(&resolved, Duration::from_secs(5)) {
        return Err(format!("failed to connect to upstream {target_addr}: {e}"));
    }
    let _ = event_tx.send(EngineEvent::Log("upstream server is reachable.".to_string()));

    let listener = TcpListener::bind(local_bind)
        .map_err(|e| format!("cannot bind local proxy on {local_bind}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set nonblocking: {e}"))?;

    if is_system_mode {
        set_system_proxy(true, local_bind);
        let _ = event_tx.send(EngineEvent::Log(
            "configured system proxy to 127.0.0.1:10890".to_string(),
        ));
    }

    let _ = event_tx.send(EngineEvent::Status("CONNECTED".to_string()));

    let tx_total = Arc::new(AtomicU64::new(0));
    let rx_total = Arc::new(AtomicU64::new(0));
    let tx_bucket = Arc::new(crate::shaper::TokenBucket::new(
        profile.default_bandwidth.effective_up(),
    ));
    let rx_bucket = Arc::new(crate::shaper::TokenBucket::new(
        profile.default_bandwidth.effective_down(),
    ));

    let tx_for_thread = tx_total.clone();
    let rx_for_thread = rx_total.clone();

    thread::spawn(move || {
        let mut last_stats = std::time::Instant::now();

        while !stop_for_thread.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((client, _)) => {
                    let prof = profile.clone();
                    let tx_cnt = tx_for_thread.clone();
                    let rx_cnt = rx_for_thread.clone();
                    let stop_conn = stop_for_thread.clone();
                    let tb = tx_bucket.clone();
                    let rb = rx_bucket.clone();

                    thread::spawn(move || {
                        handle_proxy_client(client, &prof, tx_cnt, rx_cnt, stop_conn, tb, rb);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }

            if last_stats.elapsed() >= Duration::from_secs(1) {
                last_stats = std::time::Instant::now();
                let tx = tx_for_thread.load(Ordering::Relaxed);
                let rx = rx_for_thread.load(Ordering::Relaxed);
                if event_tx.send(EngineEvent::Stats { tx, rx }).is_err() {
                    break;
                }
            }
        }

        if is_system_mode {
            set_system_proxy(false, "");
        }
        let _ = event_tx.send(EngineEvent::Status("DISCONNECTED".to_string()));
    });

    Ok(Engine::from_custom(None, Some(stop_flag), event_rx))
}

fn handle_proxy_client(
    mut client: TcpStream,
    profile: &Profile,
    tx_cnt: Arc<AtomicU64>,
    rx_cnt: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tx_bucket: Arc<crate::shaper::TokenBucket>,
    rx_bucket: Arc<crate::shaper::TokenBucket>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));

    let mut buf = [0u8; 1024];
    let Ok(n) = client.peek(&mut buf) else { return };
    if n == 0 {
        return;
    }

    let target_addr = format!("{}:{}", profile.server, profile.port);
    let resolved = target_addr
        .parse()
        .or_else(|_| {
            use std::net::ToSocketAddrs;
            target_addr
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "resolve fail"))
        });
    let Ok(sa) = resolved else { return };
    let Ok(mut upstream) = TcpStream::connect_timeout(&sa, Duration::from_secs(8)) else {
        return;
    };

    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));

    if profile.protocol == ProtocolMode::Socks5 {
        let has_auth = !profile.user.is_empty() || !profile.password.is_empty();
        if has_auth {
            if upstream.write_all(&[0x05, 0x01, 0x02]).is_err() {
                return;
            }
            let mut auth_resp = [0u8; 2];
            if upstream.read_exact(&mut auth_resp).is_err() || auth_resp[1] != 0x02 {
                return;
            }
            let u_bytes = profile.user.as_bytes();
            let p_bytes = profile.password.as_bytes();
            let mut creds = vec![0x01, u_bytes.len() as u8];
            creds.extend_from_slice(u_bytes);
            creds.push(p_bytes.len() as u8);
            creds.extend_from_slice(p_bytes);
            if upstream.write_all(&creds).is_err() {
                return;
            }
            let mut auth_ok = [0u8; 2];
            if upstream.read_exact(&mut auth_ok).is_err() || auth_ok[1] != 0x00 {
                return;
            }
        } else {
            if upstream.write_all(&[0x05, 0x01, 0x00]).is_err() {
                return;
            }
            let mut method_resp = [0u8; 2];
            if upstream.read_exact(&mut method_resp).is_err() || method_resp[1] != 0x00 {
                return;
            }
        }
    }

    let Ok(mut client_clone) = client.try_clone() else { return };
    let Ok(mut upstream_clone) = upstream.try_clone() else { return };

    let stop_up = stop.clone();
    let tx_up = tx_cnt.clone();
    let h1 = thread::spawn(move || {
        let mut b = [0u8; 16384];
        while !stop_up.load(Ordering::Relaxed) {
            let max_chunk = tx_bucket.recommended_chunk().min(b.len());
            match client.read(&mut b[..max_chunk]) {
                Ok(0) => break,
                Ok(len) => {
                    tx_bucket.throttle(len, &stop_up);
                    tx_up.fetch_add(len as u64, Ordering::Relaxed);
                    if upstream.write_all(&b[..len]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let stop_down = stop.clone();
    let rx_down = rx_cnt.clone();
    let h2 = thread::spawn(move || {
        let mut b = [0u8; 16384];
        while !stop_down.load(Ordering::Relaxed) {
            let max_chunk = rx_bucket.recommended_chunk().min(b.len());
            match upstream_clone.read(&mut b[..max_chunk]) {
                Ok(0) => break,
                Ok(len) => {
                    rx_bucket.throttle(len, &stop_down);
                    rx_down.fetch_add(len as u64, Ordering::Relaxed);
                    if client_clone.write_all(&b[..len]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let _ = h1.join();
    let _ = h2.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SpeedUnit;

    #[test]
    fn master_singbox_config_validates_with_singbox_binary() {
        let tmp = std::env::temp_dir().join(format!("oc_sb_plan_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let adblock = AdblockEngine::new(tmp.join("blocklists"));

        let mut p1 = Profile {
            protocol: ProtocolMode::WireGuard,
            server: "1.2.3.4".into(),
            port: 51820,
            wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_peer_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_address: "10.0.0.2/32".into(),
            dns: ProfileDnsConfig {
                mode: DnsMode::Quad9,
                protocol: DnsProtocol::DoT,
                prevent_leaks: true,
                block_ipv6_leaks: true,
                bypass_domains_use_direct_dns: true,
                ..Default::default()
            },
            adblock: crate::policy::ProfileAdblockConfig {
                enabled: true,
                level: AdblockLevel::Standard,
                ..Default::default()
            },
            split_tunnel: crate::policy::ProfileSplitConfig {
                mode: SplitMode::BypassSelected,
                bypass_lan: true,
                domains: vec!["local.corp".into()],
                cidrs: vec!["198.51.100.0/24".into()],
                geo_rulesets: Vec::new(),
            },
            default_bandwidth: BandwidthLimit {
                enabled: true,
                down_bytes_per_sec: 5 * 1024 * 1024,
                up_bytes_per_sec: 2 * 1024 * 1024,
                display_unit: SpeedUnit::MBytesPerSec,
                paused: false,
            },
            ..Default::default()
        };
        p1.set_app_policy(
            "chrome.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                bandwidth: BandwidthLimit {
                    enabled: true,
                    down_bytes_per_sec: 1024 * 1024,
                    up_bytes_per_sec: 512 * 1024,
                    display_unit: SpeedUnit::MBytesPerSec,
                    paused: false,
                },
                custom_dns: Some("1.1.1.1".into()),
                adblock_override: Some(true),
                force_ipv4: true,
                ..Default::default()
            },
        );
        p1.set_app_policy(
            "steam.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                bandwidth: BandwidthLimit {
                    enabled: true,
                    down_bytes_per_sec: 2 * 1024 * 1024,
                    up_bytes_per_sec: 0,
                    display_unit: SpeedUnit::MBytesPerSec,
                    paused: false,
                },
                adblock_override: Some(false),
                ..Default::default()
            },
        );

        let p2 = Profile {
            protocol: ProtocolMode::Socks5,
            server: "127.0.0.1".into(),
            port: 1080,
            ..Default::default()
        };

        let mut global = BTreeMap::new();
        global.insert(
            "discord.exe".into(),
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Relay S5".into()),
                ..Default::default()
            },
        );

        let plan = build_master_singbox_config(
            &[
                RouterBackendEntry {
                    name: "WG Primary".into(),
                    profile: p1,
                    oc_dev: None,
                    oc_iface: None,
                    oc_bind_ip: None,
                    xray_socks_port: None,
                },
                RouterBackendEntry {
                    name: "Relay S5".into(),
                    profile: p2,
                    oc_dev: None,
                    oc_iface: None,
                    oc_bind_ip: None,
                    xray_socks_port: None,
                },
            ],
            "WG Primary",
            RoutingMode::Both,
            19555,
            &global,
            &adblock,
            &tmp,
        )
        .expect("plan should build");

        assert!(plan.shaper_rules.iter().any(|r| r.key.starts_with("prof:")));
        assert!(plan.shaper_rules.iter().any(|r| r.app_name.as_deref() == Some("chrome.exe")));
        assert!(plan.shaper_rules.iter().any(|r| r.app_name.as_deref() == Some("steam.exe")));
        assert_eq!(plan.outbound_to_profile.get("wg-ep-0").map(|s| s.as_str()), Some("WG Primary"));
        assert_eq!(plan.outbound_to_profile.get("backend-1").map(|s| s.as_str()), Some("Relay S5"));
        assert_eq!(plan.outbound_to_profile.get("shaper-prof-0").map(|s| s.as_str()), Some("WG Primary"));

        if let Some(sb) = crate::engine::find_singbox() {
            let out = std::process::Command::new(&sb)
                .args(["check", "-c"])
                .arg(&plan.config_path)
                .output()
                .expect("run sing-box check");
            assert!(
                out.status.success(),
                "sing-box check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(tmp);
    }

    #[test]
    fn multi_profile_openconnect_and_wireguard_validates_with_singbox_binary() {
        let tmp = std::env::temp_dir().join(format!("oc_sb_multi_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let adblock = AdblockEngine::new(tmp.join("blocklists"));

        let oc_primary = Profile {
            protocol: ProtocolMode::OpenConnect,
            server: "vpn.example.com".into(),
            port: 443,
            dns: ProfileDnsConfig {
                mode: DnsMode::Cloudflare,
                protocol: DnsProtocol::DoH,
                prevent_leaks: true,
                block_ipv6_leaks: true,
                ..Default::default()
            },
            default_bandwidth: BandwidthLimit {
                enabled: true,
                down_bytes_per_sec: 4 * 1024 * 1024,
                up_bytes_per_sec: 1024 * 1024,
                display_unit: SpeedUnit::MBytesPerSec,
                paused: false,
            },
            ..Default::default()
        };

        let mut wg_secondary = Profile {
            protocol: ProtocolMode::WireGuard,
            server: "198.51.100.10".into(),
            port: 51820,
            wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_peer_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_address: "10.8.0.2/32".into(),
            dns: ProfileDnsConfig {
                mode: DnsMode::Quad9,
                protocol: DnsProtocol::DoT,
                prevent_leaks: true,
                ..Default::default()
            },
            adblock: crate::policy::ProfileAdblockConfig {
                enabled: true,
                level: AdblockLevel::Standard,
                ..Default::default()
            },
            split_tunnel: crate::policy::ProfileSplitConfig {
                mode: SplitMode::OnlySelected,
                bypass_lan: true,
                domains: vec!["internal.wg.local".into()],
                cidrs: vec!["10.99.0.0/16".into()],
                geo_rulesets: Vec::new(),
            },
            ..Default::default()
        };
        wg_secondary.set_app_policy(
            "firefox.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                bandwidth: BandwidthLimit {
                    enabled: true,
                    down_bytes_per_sec: 2 * 1024 * 1024,
                    up_bytes_per_sec: 0,
                    display_unit: SpeedUnit::MBytesPerSec,
                    paused: false,
                },
                ..Default::default()
            },
        );

        let plan = build_master_singbox_config(
            &[
                RouterBackendEntry {
                    name: "OC Primary".into(),
                    profile: oc_primary,
                    oc_dev: Some("OpenConnectTUN".into()),
                    oc_iface: Some("42".into()),
                    oc_bind_ip: Some("10.0.0.2".parse().unwrap()),
                    xray_socks_port: None,
                },
                RouterBackendEntry {
                    name: "WG Secondary".into(),
                    profile: wg_secondary,
                    oc_dev: None,
                    oc_iface: None,
                    oc_bind_ip: None,
                    xray_socks_port: None,
                },
            ],
            "OC Primary",
            RoutingMode::Both,
            19556,
            &BTreeMap::new(),
            &adblock,
            &tmp,
        )
        .expect("multi-profile plan should build");

        let raw = std::fs::read_to_string(&plan.config_path).unwrap();
        let cfg: Value = serde_json::from_str(&raw).unwrap();

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let oc_out = outbounds
            .iter()
            .find(|o| o["tag"] == "backend-0")
            .expect("backend-0 present");
        assert_eq!(oc_out["type"], "direct");
        assert_eq!(oc_out["bind_interface"], "OpenConnectTUN");
        assert_eq!(oc_out["inet4_bind_address"], "10.0.0.2");

        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(dns_servers.iter().any(|s| s["tag"] == "dns-vpn-0"));
        assert!(dns_servers.iter().any(|s| s["tag"] == "dns-vpn-1"));
        assert_eq!(cfg["dns"]["final"], "dns-vpn-0");

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["process_name"] == json!(["firefox.exe"]) && r["server"] == "dns-vpn-1"
        }));

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| {
            r["process_name"] == json!(["firefox.exe"])
                && r["network"] == "tcp"
                && r["outbound"] == "shaper-app-0"
        }));
        assert!(route_rules.iter().any(|r| {
            r["process_name"] == json!(["firefox.exe"])
                && r["network"] == "udp"
                && r["outbound"] == "wg-ep-1"
        }));
        assert!(route_rules.iter().any(|r| {
            r["network"] == "tcp" && r["outbound"] == "shaper-prof-0"
        }));
        assert_eq!(cfg["route"]["final"], "backend-0");

        assert_eq!(plan.outbound_to_profile.get("backend-0").map(|s| s.as_str()), Some("OC Primary"));
        assert_eq!(plan.outbound_to_profile.get("wg-ep-1").map(|s| s.as_str()), Some("WG Secondary"));
        assert_eq!(plan.outbound_to_profile.get("shaper-app-0").map(|s| s.as_str()), Some("WG Secondary"));

        if let Some(sb) = crate::engine::find_singbox() {
            let out = std::process::Command::new(&sb)
                .args(["check", "-c"])
                .arg(&plan.config_path)
                .output()
                .expect("run sing-box check");
            assert!(
                out.status.success(),
                "sing-box check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(tmp);
    }

    #[test]
    fn app_default_off_and_secondary_vpn_override_validates_with_singbox() {
        let tmp = std::env::temp_dir().join(format!("oc_sb_defoff_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let adblock = AdblockEngine::new(tmp.join("blocklists"));

        let mut prof_a = Profile {
            protocol: ProtocolMode::OpenConnect,
            server: "vpn-a.example.com".into(),
            port: 443,
            app_default_off: true,
            default_bandwidth: BandwidthLimit {
                enabled: true,
                down_bytes_per_sec: 4 * 1024 * 1024,
                up_bytes_per_sec: 0,
                display_unit: SpeedUnit::MBytesPerSec,
                paused: false,
            },
            ..Default::default()
        };
        prof_a.set_app_policy(
            "telegram.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                ..Default::default()
            },
        );
        prof_a.set_app_policy(
            "discord.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                ..Default::default()
            },
        );
        prof_a.set_app_policy(
            "chrome.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                ..Default::default()
            },
        );

        let mut prof_b = Profile {
            protocol: ProtocolMode::WireGuard,
            server: "198.51.100.20".into(),
            port: 51820,
            wg_private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_peer_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            wg_address: "10.9.0.2/32".into(),
            ..Default::default()
        };
        prof_b.set_app_policy(
            "telegram.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Profile B".into()),
                ..Default::default()
            },
        );

        let plan = build_master_singbox_config(
            &[
                RouterBackendEntry {
                    name: "Profile A".into(),
                    profile: prof_a,
                    oc_dev: Some("OpenConnectTUN".into()),
                    oc_iface: Some("42".into()),
                    oc_bind_ip: Some("10.0.0.2".parse().unwrap()),
                    xray_socks_port: None,
                },
                RouterBackendEntry {
                    name: "Profile B".into(),
                    profile: prof_b,
                    oc_dev: None,
                    oc_iface: None,
                    oc_bind_ip: None,
                    xray_socks_port: None,
                },
            ],
            "Profile A",
            RoutingMode::Both,
            19557,
            &BTreeMap::new(),
            &adblock,
            &tmp,
        )
        .expect("plan should build");

        let raw = std::fs::read_to_string(&plan.config_path).unwrap();
        let cfg: Value = serde_json::from_str(&raw).unwrap();

        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["dns"]["final"], "dns-vpn-0");

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(
            !route_rules.iter().any(|r| r.get("process_name").is_none() && r.get("outbound") == Some(&json!("shaper-prof-0"))),
            "app_default_off must not emit catch-all tcp shaper rule to primary"
        );
        assert!(route_rules.iter().any(|r| {
            r["process_name"] == json!(["telegram.exe"]) && r["outbound"] == "wg-ep-1"
        }));
        assert!(route_rules.iter().any(|r| {
            r["process_name"] == json!(["discord.exe"]) && r["outbound"] == "direct"
        }));
        assert!(route_rules.iter().any(|r| {
            r["process_name"] == json!(["chrome.exe"])
                && r["network"] == "tcp"
                && r["outbound"].as_str().is_some_and(|s| s.starts_with("shaper-app-"))
        }));

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["process_name"] == json!(["telegram.exe"]) && r["server"] == "dns-vpn-1"
        }));
        assert!(dns_rules.iter().any(|r| {
            r["process_name"] == json!(["chrome.exe"]) && r["server"] == "dns-vpn-0"
        }));
        assert!(dns_rules.iter().any(|r| {
            r["process_name"] == json!(["discord.exe"]) && r["server"] == "dns-direct"
        }));

        if let Some(sb) = crate::engine::find_singbox() {
            let out = std::process::Command::new(&sb)
                .args(["check", "-c"])
                .arg(&plan.config_path)
                .output()
                .expect("run sing-box check");
            assert!(
                out.status.success(),
                "sing-box check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(tmp);
    }

    #[test]
    fn v2ray_xray_protocols_and_selector_validate_with_singbox_binary() {
        let tmp = std::env::temp_dir().join(format!("oc_sb_v2ray_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let adblock = AdblockEngine::new(tmp.join("blocklists"));

        let (_, mut vless) = crate::v2ray::parse_share_link(
            "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2c3&type=tcp#VLESS-SG",
        )
        .unwrap();
        vless.adblock.enabled = true;
        vless.adblock.level = AdblockLevel::Standard;

        let (_, vmess) = crate::v2ray::parse_share_link(&format!(
            "vmess://{}",
            crate::v2ray::base64_encode_std(
                br#"{"v":"2","ps":"VMess-JP","add":"vmess.example.com","port":"443","id":"22222222-3333-4444-5555-666666666666","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}"#
            )
        ))
        .unwrap();

        let (_, trojan) = crate::v2ray::parse_share_link(
            "trojan://supersecret@trojan.example.com:443?type=grpc&serviceName=trgrpc&sni=trojan.example.com#Trojan-DE",
        )
        .unwrap();

        let (_, hy2) = crate::v2ray::parse_share_link(
            "hy2://hy2secret@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=obfspw&up=50&down=200#HY2-US",
        )
        .unwrap();

        let (_, tuic) = crate::v2ray::parse_share_link(
            "tuic://33333333-4444-5555-6666-777777777777:tuicpw@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&alpn=h3#TUIC-NL",
        )
        .unwrap();

        let mut rp = RoutingPolicy::default();
        rp.default_route = DefaultRoute::Profile("VLESS-SG".into());
        rp.set_app_target(
            "chrome.exe",
            crate::policy::ResolvedAppTarget::Profile("HY2-US".into()),
        );
        rp.set_app_target("steam.exe", crate::policy::ResolvedAppTarget::Direct);

        let entries = vec![
            RouterBackendEntry {
                name: "VLESS-SG".into(),
                profile: vless,
                oc_dev: None,
                oc_iface: None,
                oc_bind_ip: None,
                xray_socks_port: None,
            },
            RouterBackendEntry {
                name: "VMess-JP".into(),
                profile: vmess,
                oc_dev: None,
                oc_iface: None,
                oc_bind_ip: None,
                xray_socks_port: None,
            },
            RouterBackendEntry {
                name: "Trojan-DE".into(),
                profile: trojan,
                oc_dev: None,
                oc_iface: None,
                oc_bind_ip: None,
                xray_socks_port: None,
            },
            RouterBackendEntry {
                name: "HY2-US".into(),
                profile: hy2,
                oc_dev: None,
                oc_iface: None,
                oc_bind_ip: None,
                xray_socks_port: None,
            },
            RouterBackendEntry {
                name: "TUIC-NL".into(),
                profile: tuic,
                oc_dev: None,
                oc_iface: None,
                oc_bind_ip: None,
                xray_socks_port: None,
            },
        ];

        let plan = build_master_singbox_config_ex(
            &entries,
            "VLESS-SG",
            RoutingMode::Both,
            19558,
            &BTreeMap::new(),
            &adblock,
            &tmp,
            RouterOptions {
                local_proxy_port: 10891,
                allow_lan_proxy: false,
                block_quic_on_cap: true,
                block_quic_on_tcp: true,
                multi_mode: true,
                routing_policy: Some(&rp),
            },
        )
        .expect("V2Ray/Xray multi-protocol plan should build");

        assert!(plan.uses_default_selector);
        let raw = std::fs::read_to_string(&plan.config_path).unwrap();
        let cfg: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(cfg["route"]["final"], "default-select");

        if let Some(sb) = crate::engine::find_singbox() {
            let out = std::process::Command::new(&sb)
                .args(["check", "-c"])
                .arg(&plan.config_path)
                .output()
                .expect("run sing-box check");
            assert!(
                out.status.success(),
                "sing-box check failed for V2Ray/Xray config: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(tmp);
    }
}
