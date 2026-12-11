use std::collections::{BTreeMap, HashMap};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::profiles::{Profile, ProtocolMode};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreEnginePreference {
    #[default]
    Auto,
    SingBox,
    XrayCore,
}

impl CoreEnginePreference {
    pub const ALL: [CoreEnginePreference; 3] = [
        CoreEnginePreference::Auto,
        CoreEnginePreference::SingBox,
        CoreEnginePreference::XrayCore,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::SingBox => "sing-box",
            Self::XrayCore => "Xray-core",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
    Http,
    Xhttp,
}

impl TransportKind {
    pub const ALL: [TransportKind; 6] = [
        TransportKind::Tcp,
        TransportKind::Ws,
        TransportKind::Grpc,
        TransportKind::HttpUpgrade,
        TransportKind::Http,
        TransportKind::Xhttp,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Ws => "WebSocket",
            Self::Grpc => "gRPC",
            Self::HttpUpgrade => "HTTPUpgrade",
            Self::Http => "HTTP/2",
            Self::Xhttp => "XHTTP",
        }
    }

    pub fn from_wire(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ws" | "websocket" => Self::Ws,
            "grpc" => Self::Grpc,
            "httpupgrade" => Self::HttpUpgrade,
            "http" | "h2" => Self::Http,
            "xhttp" | "splithttp" => Self::Xhttp,
            _ => Self::Tcp,
        }
    }

    pub fn wire_name(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::HttpUpgrade => "httpupgrade",
            Self::Http => "http",
            Self::Xhttp => "xhttp",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub server_name: String,
    pub alpn: String,
    pub insecure: bool,
    pub utls_fingerprint: String,
    pub reality_enabled: bool,
    pub reality_public_key: String,
    pub reality_short_id: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_name: String::new(),
            alpn: String::new(),
            insecure: false,
            utls_fingerprint: "chrome".to_string(),
            reality_enabled: false,
            reality_public_key: String::new(),
            reality_short_id: String::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    pub kind: TransportKind,
    pub path: String,
    pub host: String,
    pub service_name: String,
    pub max_early_data: u32,
    pub early_data_header: String,
    pub xhttp_mode: String,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            kind: TransportKind::Tcp,
            path: String::new(),
            host: String::new(),
            service_name: String::new(),
            max_early_data: 0,
            early_data_header: String::new(),
            xhttp_mode: "auto".to_string(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MuxConfig {
    pub enabled: bool,
    pub protocol: String,
    pub max_connections: u16,
    pub padding: bool,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: "h2mux".to_string(),
            max_connections: 4,
            padding: false,
        }
    }
}

/// Composable configuration shared across the V2Ray/Xray/sing-box proxy ecosystem
/// (VLESS, VMess, Trojan, Hysteria2, TUIC, Shadowsocks plugins, Xray raw JSON).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct V2RayConfig {
    pub uuid: String,
    pub flow: String,
    pub security: String,
    pub alter_id: u16,
    pub packet_encoding: String,

    // Hysteria2
    pub hy2_up_mbps: u32,
    pub hy2_down_mbps: u32,
    pub hy2_obfs: String,
    pub hy2_obfs_password: String,

    // TUIC v5
    pub tuic_congestion: String,
    pub tuic_udp_relay_mode: String,
    pub tuic_zero_rtt: bool,

    // Shadowsocks SIP003 plugin
    pub ss_plugin: String,
    pub ss_plugin_opts: String,

    pub tls: TlsConfig,
    pub transport: TransportConfig,
    pub mux: MuxConfig,
    pub engine_preference: CoreEnginePreference,
    pub raw_json: String,
}

impl Default for V2RayConfig {
    fn default() -> Self {
        Self {
            uuid: String::new(),
            flow: String::new(),
            security: "auto".to_string(),
            alter_id: 0,
            packet_encoding: "xudp".to_string(),
            hy2_up_mbps: 0,
            hy2_down_mbps: 0,
            hy2_obfs: String::new(),
            hy2_obfs_password: String::new(),
            tuic_congestion: "bbr".to_string(),
            tuic_udp_relay_mode: "native".to_string(),
            tuic_zero_rtt: false,
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            tls: TlsConfig::default(),
            transport: TransportConfig::default(),
            mux: MuxConfig::default(),
            engine_preference: CoreEnginePreference::Auto,
            raw_json: String::new(),
        }
    }
}

impl V2RayConfig {
    pub fn requires_xray_core(&self, protocol: ProtocolMode) -> bool {
        if protocol == ProtocolMode::XrayRaw {
            return true;
        }
        if self.engine_preference == CoreEnginePreference::XrayCore {
            return true;
        }
        if self.engine_preference == CoreEnginePreference::SingBox {
            return false;
        }
        self.transport.kind == TransportKind::Xhttp
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub auto_update: bool,
    pub last_updated: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_ts: i64,
    pub node_count: usize,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: generate_short_id("sub"),
            name: String::new(),
            url: String::new(),
            auto_update: true,
            last_updated: None,
            upload_bytes: 0,
            download_bytes: 0,
            total_bytes: 0,
            expire_ts: 0,
            node_count: 0,
        }
    }
}

pub struct SubscriptionFetchResult {
    pub sub_id: String,
    pub sub_name: String,
    pub nodes: Vec<(String, Profile)>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_ts: i64,
    pub fetched_at: String,
}

pub fn generate_short_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos ^ (seq.wrapping_mul(0x9e3779b97f4a7c15));
    format!("{prefix}_{:012x}", mixed & 0xFFFF_FFFF_FFFF)
}

// ------------------------------------------------------------------ Base64 & URL codecs

pub fn base64_decode_lenient(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4 + 2);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for b in cleaned {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

pub fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(
            percent_decode(k).to_ascii_lowercase(),
            percent_decode(v),
        );
    }
    map
}

fn split_host_port(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    let hp = hostport.trim().trim_end_matches('/');
    if hp.is_empty() {
        return None;
    }
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    // Bare IPv6 address (contains >= 2 colons without brackets) — do not split on `:`.
    if hp.matches(':').count() > 1 {
        return Some((hp.to_string(), default_port));
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        return Some((h.to_string(), port));
    }
    Some((hp.to_string(), default_port))
}

fn parse_bool_param(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    for k in keys {
        if let Some(v) = q.get(*k) {
            let l = v.trim().to_ascii_lowercase();
            if matches!(l.as_str(), "1" | "true" | "yes" | "on") {
                return true;
            }
        }
    }
    false
}

fn parse_mbps_str(s: &str) -> u32 {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().unwrap_or(0)
}

fn apply_common_tls_and_transport(
    q: &HashMap<String, String>,
    v2: &mut V2RayConfig,
    default_tls: bool,
) {
    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if security == "reality" {
        v2.tls.enabled = true;
        v2.tls.reality_enabled = true;
    } else if security == "tls" || security == "xtls" {
        v2.tls.enabled = true;
    } else if security == "none" {
        v2.tls.enabled = false;
    } else if default_tls {
        v2.tls.enabled = true;
    }

    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")) {
        if !sni.trim().is_empty() {
            v2.tls.server_name = sni.trim().to_string();
        }
    }
    if let Some(alpn) = q.get("alpn") {
        v2.tls.alpn = alpn.trim().to_string();
    }
    if let Some(fp) = q.get("fp") {
        if !fp.trim().is_empty() {
            v2.tls.utls_fingerprint = fp.trim().to_string();
        }
    }
    if let Some(pbk) = q.get("pbk") {
        if !pbk.trim().is_empty() {
            v2.tls.reality_public_key = pbk.trim().to_string();
            v2.tls.reality_enabled = true;
            v2.tls.enabled = true;
        }
    }
    if let Some(sid) = q.get("sid") {
        v2.tls.reality_short_id = sid.trim().to_string();
    }
    if parse_bool_param(q, &["allowinsecure", "insecure", "allow_insecure"]) {
        v2.tls.insecure = true;
    }

    let net = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| s.as_str())
        .unwrap_or("tcp");
    v2.transport.kind = TransportKind::from_wire(net);
    if let Some(path) = q.get("path") {
        v2.transport.path = path.trim().to_string();
    }
    if let Some(host) = q.get("host") {
        v2.transport.host = host.trim().to_string();
    }
    if let Some(sn) = q.get("servicename").or_else(|| q.get("service_name")) {
        v2.transport.service_name = sn.trim().to_string();
    }
    if let Some(mode) = q.get("mode") {
        if !mode.trim().is_empty() && v2.transport.kind == TransportKind::Xhttp {
            v2.transport.xhttp_mode = mode.trim().to_string();
        }
    }
    if let Some(ed) = q.get("ed") {
        if let Ok(n) = ed.trim().parse::<u32>() {
            v2.transport.max_early_data = n;
        }
    }
}

// ------------------------------------------------------------------ Universal URI parser

/// Parse a single V2Ray / Xray / sing-box share link (`vless://`, `vmess://`, `trojan://`,
/// `ss://`, `hy2://`, `hysteria2://`, `tuic://`) into `(display_name, Profile)`.
pub fn parse_share_link(raw: &str) -> Option<(String, Profile)> {
    let uri = raw.trim();
    if uri.is_empty() || uri.starts_with('#') {
        return None;
    }
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless_uri(&uri[8..])
    } else if lower.starts_with("vmess://") {
        parse_vmess_uri(&uri[8..])
    } else if lower.starts_with("trojan://") {
        parse_trojan_uri(&uri[9..])
    } else if lower.starts_with("ss://") {
        parse_ss_uri(&uri[5..])
    } else if lower.starts_with("hy2://") {
        parse_hy2_uri(&uri[6..])
    } else if lower.starts_with("hysteria2://") {
        parse_hy2_uri(&uri[12..])
    } else if lower.starts_with("tuic://") {
        parse_tuic_uri(&uri[7..])
    } else {
        None
    }
}

fn parse_vless_uri(rest: &str) -> Option<(String, Profile)> {
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (uuid_raw, hostport) = authority.rsplit_once('@')?;
    let uuid = percent_decode(uuid_raw).trim().to_string();
    if uuid.is_empty() {
        return None;
    }
    let (server, port) = split_host_port(hostport, 443)?;
    let q = parse_query_map(query_str);

    let mut v2 = V2RayConfig::default();
    v2.uuid = uuid;
    if let Some(flow) = q.get("flow") {
        v2.flow = flow.trim().to_string();
    }
    if let Some(enc) = q.get("encryption") {
        if !enc.trim().is_empty() {
            v2.security = enc.trim().to_string();
        }
    }
    if let Some(pe) = q.get("packetencoding").or_else(|| q.get("packet_encoding")) {
        v2.packet_encoding = pe.trim().to_string();
    }
    apply_common_tls_and_transport(&q, &mut v2, false);
    if v2.tls.enabled && v2.tls.server_name.is_empty() {
        v2.tls.server_name = server.clone();
    }

    let name = if frag.is_empty() {
        format!("VLESS {server}:{port}")
    } else {
        frag
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Vless;
    prof.server = server;
    prof.port = port;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

fn parse_vmess_uri(rest: &str) -> Option<(String, Profile)> {
    let payload_b64 = rest.split('#').next().unwrap_or(rest).trim();
    let decoded = base64_decode_lenient(payload_b64)?;
    let json_str = String::from_utf8(decoded).ok()?;
    let val: Value = serde_json::from_str(&json_str).ok()?;

    let get_s = |k: &str| -> String {
        val.get(k)
            .and_then(|v| {
                v.as_str()
                    .map(|s| s.trim().to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .unwrap_or_default()
    };

    let server = get_s("add");
    let port = get_s("port").parse::<u16>().unwrap_or(443);
    let uuid = get_s("id");
    if server.is_empty() || uuid.is_empty() {
        return None;
    }

    let mut v2 = V2RayConfig::default();
    v2.uuid = uuid;
    v2.alter_id = get_s("aid").parse::<u16>().unwrap_or(0);
    let scy = get_s("scy");
    v2.security = if scy.is_empty() { "auto".to_string() } else { scy };

    let net = get_s("net");
    v2.transport.kind = TransportKind::from_wire(&net);
    v2.transport.host = get_s("host");
    let path = get_s("path");
    if v2.transport.kind == TransportKind::Grpc {
        v2.transport.service_name = path;
    } else {
        v2.transport.path = path;
    }

    let tls = get_s("tls").to_ascii_lowercase();
    v2.tls.enabled = tls == "tls" || tls == "1" || tls == "true";
    let sni = get_s("sni");
    v2.tls.server_name = if !sni.is_empty() {
        sni
    } else if !v2.transport.host.is_empty() {
        v2.transport.host.clone()
    } else {
        server.clone()
    };
    v2.tls.alpn = get_s("alpn");
    let fp = get_s("fp");
    if !fp.is_empty() {
        v2.tls.utls_fingerprint = fp;
    }

    let ps = get_s("ps");
    let name = if ps.is_empty() {
        format!("VMess {server}:{port}")
    } else {
        ps
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Vmess;
    prof.server = server;
    prof.port = port;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

fn parse_trojan_uri(rest: &str) -> Option<(String, Profile)> {
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (pass_raw, hostport) = authority.rsplit_once('@')?;
    let password = percent_decode(pass_raw);
    if password.is_empty() {
        return None;
    }
    let (server, port) = split_host_port(hostport, 443)?;
    let q = parse_query_map(query_str);

    let mut v2 = V2RayConfig::default();
    apply_common_tls_and_transport(&q, &mut v2, true);
    if v2.tls.enabled && v2.tls.server_name.is_empty() {
        v2.tls.server_name = server.clone();
    }

    let name = if frag.is_empty() {
        format!("Trojan {server}:{port}")
    } else {
        frag
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Trojan;
    prof.server = server;
    prof.port = port;
    prof.password = password;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

fn parse_ss_uri(rest: &str) -> Option<(String, Profile)> {
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let q = parse_query_map(query_str);

    let (method, password, server, port) = if let Some((userinfo, hostport)) = authority.rsplit_once('@')
    {
        // SIP002: ss://BASE64(method:password)@host:port or plain method:password@host:port
        let ui_pct = percent_decode(userinfo);
        let decoded_ui = if ui_pct.contains(':') {
            ui_pct
        } else {
            let bytes = base64_decode_lenient(&ui_pct)?;
            String::from_utf8(bytes).ok()?
        };
        let (m, p) = decoded_ui.split_once(':')?;
        let (h, prt) = split_host_port(hostport, 8388)?;
        (m.trim().to_string(), p.to_string(), h, prt)
    } else {
        // Legacy: ss://BASE64(method:password@host:port)
        let bytes = base64_decode_lenient(authority)?;
        let full = String::from_utf8(bytes).ok()?;
        let (ui, hp) = full.rsplit_once('@')?;
        let (m, p) = ui.split_once(':')?;
        let (h, prt) = split_host_port(hp, 8388)?;
        (m.trim().to_string(), p.to_string(), h, prt)
    };

    if server.is_empty() || method.is_empty() {
        return None;
    }

    let mut v2 = V2RayConfig::default();
    if let Some(plugin_raw) = q.get("plugin") {
        let mut parts = plugin_raw.splitn(2, ';');
        if let Some(p_name) = parts.next() {
            v2.ss_plugin = p_name.trim().to_string();
        }
        if let Some(p_opts) = parts.next() {
            v2.ss_plugin_opts = p_opts.trim().to_string();
        }
    }

    let name = if frag.is_empty() {
        format!("SS {server}:{port}")
    } else {
        frag
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Shadowsocks;
    prof.server = server;
    prof.port = port;
    prof.ss_cipher = method;
    prof.password = password;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

fn parse_hy2_uri(rest: &str) -> Option<(String, Profile)> {
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (pass_raw, hostport) = authority.rsplit_once('@')?;
    let password = percent_decode(pass_raw);
    let (server, port) = split_host_port(hostport, 443)?;
    let q = parse_query_map(query_str);

    let mut v2 = V2RayConfig::default();
    v2.tls.enabled = true;
    v2.tls.server_name = q
        .get("sni")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| server.clone());
    v2.tls.insecure = parse_bool_param(&q, &["insecure", "allowinsecure"]);
    if let Some(obfs) = q.get("obfs") {
        if !obfs.eq_ignore_ascii_case("none") {
            v2.hy2_obfs = obfs.trim().to_string();
        }
    }
    if let Some(op) = q.get("obfs-password").or_else(|| q.get("obfs_password")) {
        v2.hy2_obfs_password = op.trim().to_string();
    }
    if let Some(up) = q.get("up").or_else(|| q.get("upmbps")) {
        v2.hy2_up_mbps = parse_mbps_str(up);
    }
    if let Some(dn) = q.get("down").or_else(|| q.get("downmbps")) {
        v2.hy2_down_mbps = parse_mbps_str(dn);
    }

    let name = if frag.is_empty() {
        format!("Hysteria2 {server}:{port}")
    } else {
        frag
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Hysteria2;
    prof.server = server;
    prof.port = port;
    prof.password = password;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

fn parse_tuic_uri(rest: &str) -> Option<(String, Profile)> {
    let (main_part, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (creds, hostport) = authority.rsplit_once('@')?;
    let (uuid_raw, pass_raw) = creds.split_once(':').unwrap_or((creds, ""));
    let uuid = percent_decode(uuid_raw).trim().to_string();
    let password = percent_decode(pass_raw);
    if uuid.is_empty() {
        return None;
    }
    let (server, port) = split_host_port(hostport, 443)?;
    let q = parse_query_map(query_str);

    let mut v2 = V2RayConfig::default();
    v2.uuid = uuid;
    v2.tls.enabled = true;
    v2.tls.server_name = q
        .get("sni")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| server.clone());
    v2.tls.alpn = q
        .get("alpn")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "h3".to_string());
    v2.tls.insecure = parse_bool_param(&q, &["allow_insecure", "allowinsecure", "insecure"]);
    if let Some(cc) = q.get("congestion_control") {
        if !cc.trim().is_empty() {
            v2.tuic_congestion = cc.trim().to_string();
        }
    }
    if let Some(ur) = q.get("udp_relay_mode") {
        if !ur.trim().is_empty() {
            v2.tuic_udp_relay_mode = ur.trim().to_string();
        }
    }
    v2.tuic_zero_rtt = parse_bool_param(&q, &["reduce_rtt", "zero_rtt"]);

    let name = if frag.is_empty() {
        format!("TUIC {server}:{port}")
    } else {
        frag
    };
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::Tuic;
    prof.server = server;
    prof.port = port;
    prof.password = password;
    prof.mode = "tun".to_string();
    prof.v2ray = v2;
    Some((name, prof))
}

// ------------------------------------------------------------------ JSON config parsers (sing-box / Xray / backup)

fn json_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| {
            x.as_str()
                .map(|s| s.trim().to_string())
                .or_else(|| x.as_u64().map(|n| n.to_string()))
                .or_else(|| x.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default()
}

fn json_u16(v: &Value, key: &str) -> Option<u16> {
    let val = v.get(key)?;
    if let Some(n) = val.as_u64() {
        return u16::try_from(n).ok();
    }
    val.as_str().and_then(|s| s.trim().parse::<u16>().ok())
}

fn json_u32(v: &Value, key: &str) -> Option<u32> {
    let val = v.get(key)?;
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).ok();
    }
    val.as_str().and_then(|s| s.trim().parse::<u32>().ok())
}

fn json_bool(v: &Value, key: &str) -> Option<bool> {
    let val = v.get(key)?;
    if let Some(b) = val.as_bool() {
        return Some(b);
    }
    val.as_str().map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn json_str_or_array_joined(v: Option<&Value>, sep: &str) -> String {
    let Some(val) = v else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return s.trim().to_string();
    }
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(sep);
    }
    String::new()
}

fn json_first_str(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return s.trim().to_string();
    }
    if let Some(arr) = val.as_array() {
        if let Some(first) = arr.iter().filter_map(|x| x.as_str().map(str::trim)).find(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    String::new()
}

fn is_generic_outbound_tag(tag: &str) -> bool {
    matches!(
        tag.trim().to_ascii_lowercase().as_str(),
        "" | "proxy" | "out" | "outbound" | "default" | "vpn" | "main" | "wg" | "wireguard"
    )
}

fn pick_profile_name(
    tag: &str,
    source_hint: Option<&str>,
    proto_label: &str,
    server: &str,
    port: u16,
    multi_items: bool,
) -> String {
    let clean_tag = tag.trim();
    let clean_hint = source_hint.map(str::trim).filter(|s| !s.is_empty());
    if !clean_tag.is_empty() && (!is_generic_outbound_tag(clean_tag) || clean_hint.is_none() || multi_items) {
        return clean_tag.to_string();
    }
    if let Some(hint) = clean_hint {
        return hint.to_string();
    }
    if !server.is_empty() {
        format!("{proto_label} {server}:{port}")
    } else {
        format!("{proto_label} Imported")
    }
}

fn apply_singbox_tls(obj: &Value, v2: &mut V2RayConfig, server: &str, default_tls: bool) {
    let Some(tls) = obj.get("tls").and_then(|v| v.as_object()) else {
        v2.tls.enabled = default_tls;
        if default_tls && v2.tls.server_name.is_empty() {
            v2.tls.server_name = server.to_string();
        }
        return;
    };
    let tls_val = Value::Object(tls.clone());
    v2.tls.enabled = json_bool(&tls_val, "enabled").unwrap_or(default_tls);
    let sni = json_str(&tls_val, "server_name");
    if !sni.is_empty() {
        v2.tls.server_name = sni;
    } else if v2.tls.enabled {
        v2.tls.server_name = server.to_string();
    }
    let alpn = json_str_or_array_joined(tls.get("alpn"), ",");
    if !alpn.is_empty() {
        v2.tls.alpn = alpn;
    }
    v2.tls.insecure = json_bool(&tls_val, "insecure").unwrap_or(false);
    if let Some(utls) = tls.get("utls") {
        let fp = json_str(utls, "fingerprint");
        if json_bool(utls, "enabled").unwrap_or(!fp.is_empty()) && !fp.is_empty() {
            v2.tls.utls_fingerprint = fp;
        } else {
            v2.tls.utls_fingerprint.clear();
        }
    } else {
        v2.tls.utls_fingerprint.clear();
    }
    if let Some(reality) = tls.get("reality") {
        let pbk = json_str(reality, "public_key");
        let enabled = json_bool(reality, "enabled").unwrap_or(!pbk.is_empty());
        if enabled {
            v2.tls.enabled = true;
            v2.tls.reality_enabled = true;
            v2.tls.reality_public_key = pbk;
            v2.tls.reality_short_id = json_str(reality, "short_id");
        }
    }
}

fn apply_singbox_transport(obj: &Value, v2: &mut V2RayConfig) {
    let Some(tr) = obj.get("transport") else {
        return;
    };
    let kind_str = json_str(tr, "type");
    if kind_str.is_empty() {
        return;
    }
    v2.transport.kind = TransportKind::from_wire(&kind_str);
    match v2.transport.kind {
        TransportKind::Ws => {
            v2.transport.path = json_str(tr, "path");
            if let Some(headers) = tr.get("headers") {
                let h = json_str(headers, "Host");
                v2.transport.host = if !h.is_empty() {
                    h
                } else {
                    json_str(headers, "host")
                };
            }
            if let Some(ed) = json_u32(tr, "max_early_data") {
                v2.transport.max_early_data = ed;
            }
            let edh = json_str(tr, "early_data_header_name");
            if !edh.is_empty() {
                v2.transport.early_data_header = edh;
            }
        }
        TransportKind::Grpc => {
            v2.transport.service_name = json_str(tr, "service_name");
        }
        TransportKind::HttpUpgrade => {
            v2.transport.path = json_str(tr, "path");
            v2.transport.host = json_first_str(tr.get("host"));
        }
        TransportKind::Http => {
            v2.transport.path = json_str(tr, "path");
            v2.transport.host = json_first_str(tr.get("host"));
        }
        TransportKind::Xhttp => {
            v2.transport.path = json_str(tr, "path");
            v2.transport.host = json_first_str(tr.get("host"));
            let m = json_str(tr, "mode");
            if !m.is_empty() {
                v2.transport.xhttp_mode = m;
            }
            v2.engine_preference = CoreEnginePreference::XrayCore;
        }
        TransportKind::Tcp => {}
    }
}

fn apply_singbox_mux(obj: &Value, v2: &mut V2RayConfig) {
    let Some(mux) = obj.get("multiplex") else {
        return;
    };
    if json_bool(mux, "enabled").unwrap_or(false) {
        v2.mux.enabled = true;
        let proto = json_str(mux, "protocol");
        if !proto.is_empty() {
            v2.mux.protocol = proto;
        }
        if let Some(mc) = json_u16(mux, "max_connections") {
            if mc > 0 {
                v2.mux.max_connections = mc;
            }
        }
        v2.mux.padding = json_bool(mux, "padding").unwrap_or(false);
    }
}

fn parse_singbox_outbound(
    obj: &Value,
    source_hint: Option<&str>,
    multi_items: bool,
) -> Option<(String, Profile)> {
    let kind = obj.get("type")?.as_str()?.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "direct" | "block" | "dns" | "selector" | "urltest" | "tun" | "mixed" | "tproxy" | "redirect"
    ) {
        return None;
    }

    let tag = json_str(obj, "tag");
    let mut prof = Profile::default();
    prof.mode = "tun".to_string();

    match kind.as_str() {
        "vless" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(443);
            let uuid = json_str(obj, "uuid");
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.uuid = uuid;
            v2.flow = json_str(obj, "flow");
            let pe = json_str(obj, "packet_encoding");
            if !pe.is_empty() {
                v2.packet_encoding = pe;
            }
            apply_singbox_tls(obj, &mut v2, &server, false);
            apply_singbox_transport(obj, &mut v2);
            apply_singbox_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Vless;
            prof.server = server.clone();
            prof.port = port;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "VLESS", &server, port, multi_items), prof))
        }
        "vmess" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(443);
            let uuid = json_str(obj, "uuid");
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.uuid = uuid;
            let sec = json_str(obj, "security");
            v2.security = if sec.is_empty() { "auto".to_string() } else { sec };
            v2.alter_id = json_u16(obj, "alter_id").unwrap_or(0);
            let pe = json_str(obj, "packet_encoding");
            if !pe.is_empty() {
                v2.packet_encoding = pe;
            }
            apply_singbox_tls(obj, &mut v2, &server, false);
            apply_singbox_transport(obj, &mut v2);
            apply_singbox_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Vmess;
            prof.server = server.clone();
            prof.port = port;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "VMess", &server, port, multi_items), prof))
        }
        "trojan" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(443);
            let password = json_str(obj, "password");
            if server.is_empty() || password.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            apply_singbox_tls(obj, &mut v2, &server, true);
            apply_singbox_transport(obj, &mut v2);
            apply_singbox_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Trojan;
            prof.server = server.clone();
            prof.port = port;
            prof.password = password;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "Trojan", &server, port, multi_items), prof))
        }
        "hysteria2" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(443);
            let password = json_str(obj, "password");
            if server.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.hy2_up_mbps = json_u32(obj, "up_mbps").unwrap_or(0);
            v2.hy2_down_mbps = json_u32(obj, "down_mbps").unwrap_or(0);
            if let Some(obfs) = obj.get("obfs") {
                v2.hy2_obfs = json_str(obfs, "type");
                v2.hy2_obfs_password = json_str(obfs, "password");
            }
            apply_singbox_tls(obj, &mut v2, &server, true);
            prof.protocol = ProtocolMode::Hysteria2;
            prof.server = server.clone();
            prof.port = port;
            prof.password = password;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "Hysteria2", &server, port, multi_items), prof))
        }
        "tuic" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(443);
            let uuid = json_str(obj, "uuid");
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.uuid = uuid;
            let cc = json_str(obj, "congestion_control");
            if !cc.is_empty() {
                v2.tuic_congestion = cc;
            }
            let urm = json_str(obj, "udp_relay_mode");
            if !urm.is_empty() {
                v2.tuic_udp_relay_mode = urm;
            }
            v2.tuic_zero_rtt = json_bool(obj, "zero_rtt_handshake").unwrap_or(false);
            apply_singbox_tls(obj, &mut v2, &server, true);
            if v2.tls.alpn.is_empty() {
                v2.tls.alpn = "h3".to_string();
            }
            prof.protocol = ProtocolMode::Tuic;
            prof.server = server.clone();
            prof.port = port;
            prof.password = json_str(obj, "password");
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "TUIC", &server, port, multi_items), prof))
        }
        "shadowsocks" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(8388);
            let method = json_str(obj, "method");
            if server.is_empty() || method.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.ss_plugin = json_str(obj, "plugin");
            v2.ss_plugin_opts = json_str(obj, "plugin_opts");
            apply_singbox_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Shadowsocks;
            prof.server = server.clone();
            prof.port = port;
            prof.ss_cipher = method;
            prof.password = json_str(obj, "password");
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "SS", &server, port, multi_items), prof))
        }
        "socks" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(1080);
            if server.is_empty() {
                return None;
            }
            let ver = json_str(obj, "version").to_ascii_lowercase();
            prof.protocol = if ver == "4" || ver == "4a" {
                ProtocolMode::Socks4
            } else {
                ProtocolMode::Socks5
            };
            prof.server = server.clone();
            prof.port = port;
            prof.user = json_str(obj, "username");
            prof.password = json_str(obj, "password");
            Some((pick_profile_name(&tag, source_hint, "SOCKS", &server, port, multi_items), prof))
        }
        "http" => {
            let server = json_str(obj, "server");
            let port = json_u16(obj, "server_port").unwrap_or(8080);
            if server.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::Http;
            prof.server = server.clone();
            prof.port = port;
            prof.user = json_str(obj, "username");
            prof.password = json_str(obj, "password");
            Some((pick_profile_name(&tag, source_hint, "HTTP", &server, port, multi_items), prof))
        }
        "wireguard" => {
            // Supports both sing-box 1.11+ `endpoints` (peers[]) and legacy `outbounds` WireGuard schema
            let peer0 = obj.get("peers").and_then(|p| p.as_array()).and_then(|a| a.first());
            let server = peer0
                .map(|p| json_str(p, "address"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| json_str(obj, "server"));
            let port = peer0
                .and_then(|p| json_u16(p, "port"))
                .or_else(|| json_u16(obj, "server_port"))
                .unwrap_or(51820);
            let priv_key = json_str(obj, "private_key");
            let pub_key = peer0
                .map(|p| json_str(p, "public_key"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| json_str(obj, "peer_public_key"));
            if server.is_empty() || priv_key.is_empty() || pub_key.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::WireGuard;
            prof.server = server.clone();
            prof.port = port;
            prof.wg_private_key = priv_key;
            prof.wg_peer_public_key = pub_key;
            prof.wg_preshared_key = peer0
                .map(|p| json_str(p, "pre_shared_key"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| json_str(obj, "pre_shared_key"));
            let addr = json_str_or_array_joined(obj.get("address").or_else(|| obj.get("local_address")), ", ");
            if !addr.is_empty() {
                prof.wg_address = addr;
            }
            let allowed = peer0
                .map(|p| json_str_or_array_joined(p.get("allowed_ips"), ", "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "0.0.0.0/0".to_string());
            prof.wg_allowed_ips = allowed;
            if let Some(mtu) = json_u16(obj, "mtu") {
                if mtu >= 1200 {
                    prof.wg_mtu = mtu;
                }
            }
            Some((pick_profile_name(&tag, source_hint, "WG", &server, port, multi_items), prof))
        }
        _ => None,
    }
}

fn apply_xray_stream_settings(stream: Option<&Value>, v2: &mut V2RayConfig, server: &str, default_tls: bool) {
    let Some(st) = stream else {
        v2.tls.enabled = default_tls;
        if default_tls && v2.tls.server_name.is_empty() {
            v2.tls.server_name = server.to_string();
        }
        return;
    };

    let net = json_str(st, "network");
    if !net.is_empty() {
        v2.transport.kind = TransportKind::from_wire(&net);
    }

    let sec = json_str(st, "security").to_ascii_lowercase();
    match sec.as_str() {
        "reality" => {
            v2.tls.enabled = true;
            v2.tls.reality_enabled = true;
            if let Some(rs) = st.get("realitySettings") {
                let sni = json_str(rs, "serverName");
                v2.tls.server_name = if !sni.is_empty() { sni } else { server.to_string() };
                let fp = json_str(rs, "fingerprint");
                if !fp.is_empty() {
                    v2.tls.utls_fingerprint = fp;
                }
                v2.tls.reality_public_key = json_str(rs, "publicKey");
                v2.tls.reality_short_id = json_str(rs, "shortId");
            }
        }
        "tls" => {
            v2.tls.enabled = true;
            v2.tls.reality_enabled = false;
            if let Some(ts) = st.get("tlsSettings") {
                let sni = json_str(ts, "serverName");
                v2.tls.server_name = if !sni.is_empty() { sni } else { server.to_string() };
                let alpn = json_str_or_array_joined(ts.get("alpn"), ",");
                if !alpn.is_empty() {
                    v2.tls.alpn = alpn;
                }
                v2.tls.insecure = json_bool(ts, "allowInsecure").unwrap_or(false);
                let fp = json_str(ts, "fingerprint");
                if !fp.is_empty() {
                    v2.tls.utls_fingerprint = fp;
                }
            } else {
                v2.tls.server_name = server.to_string();
            }
        }
        "none" => {
            v2.tls.enabled = false;
            v2.tls.reality_enabled = false;
        }
        _ => {
            v2.tls.enabled = default_tls;
            if default_tls && v2.tls.server_name.is_empty() {
                v2.tls.server_name = server.to_string();
            }
        }
    }

    match v2.transport.kind {
        TransportKind::Ws => {
            if let Some(ws) = st.get("wsSettings") {
                v2.transport.path = json_str(ws, "path");
                let h = json_str(ws, "host");
                if !h.is_empty() {
                    v2.transport.host = h;
                } else if let Some(headers) = ws.get("headers") {
                    let hh = json_str(headers, "Host");
                    v2.transport.host = if !hh.is_empty() { hh } else { json_str(headers, "host") };
                }
            }
        }
        TransportKind::Grpc => {
            if let Some(gs) = st.get("grpcSettings") {
                v2.transport.service_name = json_str(gs, "serviceName");
            }
        }
        TransportKind::HttpUpgrade => {
            if let Some(hu) = st.get("httpupgradeSettings") {
                v2.transport.path = json_str(hu, "path");
                v2.transport.host = json_str(hu, "host");
            }
        }
        TransportKind::Http => {
            if let Some(hs) = st.get("httpSettings") {
                v2.transport.path = json_str(hs, "path");
                v2.transport.host = json_first_str(hs.get("host"));
            }
        }
        TransportKind::Xhttp => {
            if let Some(xs) = st.get("xhttpSettings").or_else(|| st.get("splithttpSettings")) {
                v2.transport.path = json_str(xs, "path");
                v2.transport.host = json_str(xs, "host");
                let mode = json_str(xs, "mode");
                if !mode.is_empty() {
                    v2.transport.xhttp_mode = mode;
                }
            }
            v2.engine_preference = CoreEnginePreference::XrayCore;
        }
        TransportKind::Tcp => {}
    }
}

fn apply_xray_mux(obj: &Value, v2: &mut V2RayConfig) {
    let Some(mux) = obj.get("mux") else {
        return;
    };
    if json_bool(mux, "enabled").unwrap_or(false) {
        v2.mux.enabled = true;
        if let Some(c) = json_u16(mux, "concurrency") {
            if c > 0 {
                v2.mux.max_connections = c;
            }
        }
    }
}

fn parse_xray_outbound(
    obj: &Value,
    source_hint: Option<&str>,
    multi_items: bool,
) -> Option<(String, Profile)> {
    let proto = obj.get("protocol")?.as_str()?.trim().to_ascii_lowercase();
    if matches!(
        proto.as_str(),
        "freedom" | "blackhole" | "dns" | "loopback" | "direct" | "block" | "dokodemo-door"
    ) {
        return None;
    }

    let tag = json_str(obj, "tag");
    let settings = obj.get("settings")?;
    let stream = obj.get("streamSettings");
    let mut prof = Profile::default();
    prof.mode = "tun".to_string();

    match proto.as_str() {
        "vless" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let server = json_str(vnext, "address");
            let port = json_u16(vnext, "port").unwrap_or(443);
            let user = vnext.get("users")?.as_array()?.first()?;
            let uuid = json_str(user, "id");
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.uuid = uuid;
            v2.flow = json_str(user, "flow");
            let enc = json_str(user, "encryption");
            v2.security = if enc.is_empty() { "none".to_string() } else { enc };
            apply_xray_stream_settings(stream, &mut v2, &server, false);
            apply_xray_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Vless;
            prof.server = server.clone();
            prof.port = port;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "VLESS", &server, port, multi_items), prof))
        }
        "vmess" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let server = json_str(vnext, "address");
            let port = json_u16(vnext, "port").unwrap_or(443);
            let user = vnext.get("users")?.as_array()?.first()?;
            let uuid = json_str(user, "id");
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            v2.uuid = uuid;
            v2.alter_id = json_u16(user, "alterId").unwrap_or(0);
            let sec = json_str(user, "security");
            v2.security = if sec.is_empty() { "auto".to_string() } else { sec };
            apply_xray_stream_settings(stream, &mut v2, &server, false);
            apply_xray_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Vmess;
            prof.server = server.clone();
            prof.port = port;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "VMess", &server, port, multi_items), prof))
        }
        "trojan" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = json_str(srv, "address");
            let port = json_u16(srv, "port").unwrap_or(443);
            let password = json_str(srv, "password");
            if server.is_empty() || password.is_empty() {
                return None;
            }
            let mut v2 = V2RayConfig::default();
            apply_xray_stream_settings(stream, &mut v2, &server, true);
            apply_xray_mux(obj, &mut v2);
            prof.protocol = ProtocolMode::Trojan;
            prof.server = server.clone();
            prof.port = port;
            prof.password = password;
            prof.v2ray = v2;
            Some((pick_profile_name(&tag, source_hint, "Trojan", &server, port, multi_items), prof))
        }
        "shadowsocks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = json_str(srv, "address");
            let port = json_u16(srv, "port").unwrap_or(8388);
            let method = json_str(srv, "method");
            if server.is_empty() || method.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::Shadowsocks;
            prof.server = server.clone();
            prof.port = port;
            prof.ss_cipher = method;
            prof.password = json_str(srv, "password");
            Some((pick_profile_name(&tag, source_hint, "SS", &server, port, multi_items), prof))
        }
        "socks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = json_str(srv, "address");
            let port = json_u16(srv, "port").unwrap_or(1080);
            if server.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::Socks5;
            prof.server = server.clone();
            prof.port = port;
            if let Some(u) = srv.get("users").and_then(|u| u.as_array()).and_then(|a| a.first()) {
                prof.user = json_str(u, "user");
                prof.password = json_str(u, "pass");
            }
            Some((pick_profile_name(&tag, source_hint, "SOCKS", &server, port, multi_items), prof))
        }
        "http" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = json_str(srv, "address");
            let port = json_u16(srv, "port").unwrap_or(8080);
            if server.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::Http;
            prof.server = server.clone();
            prof.port = port;
            if let Some(u) = srv.get("users").and_then(|u| u.as_array()).and_then(|a| a.first()) {
                prof.user = json_str(u, "user");
                prof.password = json_str(u, "pass");
            }
            Some((pick_profile_name(&tag, source_hint, "HTTP", &server, port, multi_items), prof))
        }
        "wireguard" => {
            let peer0 = settings.get("peers")?.as_array()?.first()?;
            let ep = json_str(peer0, "endpoint");
            let (server, port) = split_host_port(&ep, 51820)?;
            let priv_key = json_str(settings, "secretKey");
            let pub_key = json_str(peer0, "publicKey");
            if server.is_empty() || priv_key.is_empty() || pub_key.is_empty() {
                return None;
            }
            prof.protocol = ProtocolMode::WireGuard;
            prof.server = server.clone();
            prof.port = port;
            prof.wg_private_key = priv_key;
            prof.wg_peer_public_key = pub_key;
            prof.wg_preshared_key = json_str(peer0, "preSharedKey");
            let addr = json_str_or_array_joined(settings.get("address"), ", ");
            if !addr.is_empty() {
                prof.wg_address = addr;
            }
            let allowed = json_str_or_array_joined(peer0.get("allowedIPs"), ", ");
            if !allowed.is_empty() {
                prof.wg_allowed_ips = allowed;
            }
            if let Some(mtu) = json_u16(settings, "mtu") {
                if mtu >= 1200 {
                    prof.wg_mtu = mtu;
                }
            }
            Some((pick_profile_name(&tag, source_hint, "WG", &server, port, multi_items), prof))
        }
        _ => None,
    }
}

/// Extract a representative server host from any sing-box or Xray JSON config for UI display.
pub fn extract_json_server_hint(val: &Value) -> Option<String> {
    let check_obj = |obj: &Value| -> Option<String> {
        let s = json_str(obj, "server");
        if !s.is_empty() {
            return Some(s);
        }
        if let Some(settings) = obj.get("settings") {
            for key in ["vnext", "servers"] {
                if let Some(addr) = settings
                    .get(key)
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .map(|x| json_str(x, "address"))
                    .filter(|s| !s.is_empty())
                {
                    return Some(addr);
                }
            }
            if let Some(ep) = settings
                .get("peers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .map(|x| json_str(x, "endpoint"))
                .filter(|s| !s.is_empty())
            {
                if let Some((h, _)) = split_host_port(&ep, 51820) {
                    return Some(h);
                }
            }
        }
        if let Some(peer) = obj.get("peers").and_then(|v| v.as_array()).and_then(|a| a.first()) {
            let a = json_str(peer, "address");
            if !a.is_empty() {
                return Some(a);
            }
        }
        None
    };

    if let Some(s) = check_obj(val) {
        return Some(s);
    }
    for arr_key in ["outbounds", "endpoints"] {
        if let Some(arr) = val.get(arr_key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = check_obj(item) {
                    return Some(s);
                }
            }
        }
    }
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(s) = check_obj(item) {
                return Some(s);
            }
        }
    }
    None
}

/// Returns true if `raw` parses as a valid JSON object or array (used by UI to offer Raw Xray mode).
pub fn looks_like_json_payload(raw: &str) -> bool {
    let t = raw.trim().trim_start_matches('\u{feff}').trim();
    (t.starts_with('{') || t.starts_with('[')) && serde_json::from_str::<Value>(t).is_ok()
}

fn make_raw_xray_profile(trimmed: &str, val: &Value, source_hint: Option<&str>) -> (String, Profile) {
    let server = extract_json_server_hint(val).unwrap_or_else(|| "xray-json".to_string());
    let name = source_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Xray {server}"));
    let mut prof = Profile::default();
    prof.protocol = ProtocolMode::XrayRaw;
    prof.server = server;
    prof.port = 443;
    prof.mode = "tun".to_string();
    prof.v2ray.engine_preference = CoreEnginePreference::XrayCore;
    prof.v2ray.raw_json = trimmed.to_string();
    (name, prof)
}

fn parse_json_import(
    trimmed: &str,
    val: &Value,
    source_hint: Option<&str>,
    force_raw_xray_json: bool,
) -> Vec<(String, Profile)> {
    // 1. OpenConnect Backup JSON: { "profiles": { "<name>": Profile, ... } }
    if !force_raw_xray_json {
        if let Some(profs_obj) = val.get("profiles").and_then(|v| v.as_object()) {
            let mut out = Vec::new();
            for (k, v) in profs_obj {
                if let Ok(p) = serde_json::from_value::<Profile>(v.clone()) {
                    out.push((k.clone(), p));
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    // 2. Force Raw Xray JSON mode (NekoBox "Custom Config" style)
    if force_raw_xray_json
        && (val.get("outbounds").is_some()
            || val.get("protocol").is_some()
            || val.get("inbounds").is_some())
    {
        return vec![make_raw_xray_profile(trimmed, val, source_hint)];
    }

    // 3. Structured sing-box / Xray outbounds & endpoints extraction
    let mut candidates: Vec<&Value> = Vec::new();
    if let Some(arr) = val.get("outbounds").and_then(|v| v.as_array()) {
        candidates.extend(arr.iter());
    }
    if let Some(arr) = val.get("endpoints").and_then(|v| v.as_array()) {
        candidates.extend(arr.iter());
    }
    if let Some(arr) = val.as_array() {
        candidates.extend(arr.iter());
    }
    if candidates.is_empty() && (val.get("type").is_some() || val.get("protocol").is_some()) {
        candidates.push(val);
    }

    let proxy_candidates = candidates
        .iter()
        .filter(|item| {
            let kind = item
                .get("type")
                .or_else(|| item.get("protocol"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            !matches!(
                kind.as_str(),
                "" | "direct"
                    | "block"
                    | "dns"
                    | "selector"
                    | "urltest"
                    | "tun"
                    | "mixed"
                    | "tproxy"
                    | "redirect"
                    | "freedom"
                    | "blackhole"
                    | "loopback"
                    | "dokodemo-door"
            )
        })
        .count();
    let multi = proxy_candidates > 1;
    let mut parsed = Vec::new();
    for item in candidates {
        if let Some(p) = parse_singbox_outbound(item, source_hint, multi) {
            parsed.push(p);
        } else if let Some(p) = parse_xray_outbound(item, source_hint, multi) {
            parsed.push(p);
        }
    }
    if !parsed.is_empty() {
        return parsed;
    }

    // 4. OpenConnect raw profiles.json map: { "<name>": Profile, ... }
    if !force_raw_xray_json {
        if let Some(map_obj) = val.as_object() {
            if !map_obj.contains_key("outbounds")
                && !map_obj.contains_key("inbounds")
                && !map_obj.contains_key("protocol")
                && !map_obj.contains_key("type")
            {
                let mut map_out: BTreeMap<String, Profile> = BTreeMap::new();
                for (k, v) in map_obj {
                    if v.get("protocol").is_some()
                        && (v.get("server").is_some() || v.get("v2ray").is_some())
                    {
                        if let Ok(p) = serde_json::from_value::<Profile>(v.clone()) {
                            map_out.insert(k.clone(), p);
                        }
                    }
                }
                if !map_out.is_empty() {
                    return map_out.into_iter().collect();
                }
            }
        }
    }

    // 5. Fallback: preserve unrecognized Xray JSON config verbatim as XrayRaw
    if val.get("outbounds").is_some()
        || val.get("protocol").is_some()
        || val.get("inbounds").is_some()
    {
        return vec![make_raw_xray_profile(trimmed, val, source_hint)];
    }

    Vec::new()
}

/// Auto-detect and parse any clipboard / file / subscription import payload:
/// - WireGuard `.conf`
/// - sing-box JSON configs & outbounds / endpoints (VLESS, VMess, Trojan, Hysteria2, TUIC, SS, SOCKS, HTTP, WireGuard)
/// - Xray / V2Ray JSON configs & outbounds (or verbatim `XrayRaw` when `force_raw_xray_json` is set)
/// - OpenConnect backup JSON / `profiles.json`
/// - Single or multi-line share URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`)
/// - Base64-encoded subscription list of URIs
pub fn parse_import_bundle_named(
    raw: &str,
    source_hint: Option<&str>,
    force_raw_xray_json: bool,
) -> Vec<(String, Profile)> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // 1. WireGuard INI config
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        if let Some(wg) = crate::profiles::Profiles::parse_wg_conf(trimmed) {
            let name = source_hint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if wg.server.is_empty() {
                        "WireGuard Imported".to_string()
                    } else {
                        format!("WG {}", wg.server)
                    }
                });
            return vec![(name, wg)];
        }
    }

    // 2. JSON configs (sing-box, Xray/V2Ray, OpenConnect backup, single outbound, or array)
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let json_profiles = parse_json_import(trimmed, &val, source_hint, force_raw_xray_json);
            if !json_profiles.is_empty() {
                return json_profiles;
            }
        }
    }

    // 3. Direct URI lines
    let mut parsed = Vec::new();
    for line in trimmed.lines() {
        if let Some(item) = parse_share_link(line) {
            parsed.push(item);
        }
    }
    if !parsed.is_empty() {
        return parsed;
    }

    // 4. Base64-encoded subscription payload
    if let Some(decoded_bytes) = base64_decode_lenient(trimmed) {
        if let Ok(decoded_text) = String::from_utf8(decoded_bytes) {
            for line in decoded_text.lines() {
                if let Some(item) = parse_share_link(line) {
                    parsed.push(item);
                }
            }
        }
    }

    parsed
}

/// Auto-detect and parse any clipboard / subscription import payload.
pub fn parse_import_bundle(raw: &str) -> Vec<(String, Profile)> {
    parse_import_bundle_named(raw, None, false)
}

/// Read one or more local config files (`.json`, `.conf`, `.txt`) into
/// `((display_filename, file_stem, utf8_contents), error_messages)`.
pub fn read_config_files(paths: &[PathBuf]) -> (Vec<(String, String, String)>, Vec<String>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        match std::fs::read_to_string(path) {
            Ok(content) => files.push((display_name, stem, content)),
            Err(e) => errors.push(format!("{display_name}: {e}")),
        }
    }
    (files, errors)
}

/// Export a V2Ray / Xray / Shadowsocks / Hysteria2 / TUIC profile to a standard share link URI.
pub fn export_share_link(name: &str, p: &Profile) -> Option<String> {
    let v2 = &p.v2ray;
    let host = if p.server.contains(':') && !p.server.starts_with('[') {
        format!("[{}]", p.server)
    } else {
        p.server.clone()
    };
    let frag = percent_encode(name);

    let eff_port = p.effective_port();
    match p.protocol {
        ProtocolMode::Vless => {
            let vless_enc = if v2.security.is_empty() || v2.security == "auto" {
                "none".to_string()
            } else {
                v2.security.clone()
            };
            let mut params = vec![
                ("encryption".to_string(), vless_enc),
                ("type".to_string(), v2.transport.kind.wire_name().to_string()),
            ];
            if !v2.flow.is_empty() {
                params.push(("flow".into(), v2.flow.clone()));
            }
            if !v2.packet_encoding.is_empty() {
                params.push(("packetEncoding".into(), v2.packet_encoding.clone()));
            }
            if v2.tls.reality_enabled {
                params.push(("security".into(), "reality".into()));
                if !v2.tls.reality_public_key.is_empty() {
                    params.push(("pbk".into(), v2.tls.reality_public_key.clone()));
                }
                if !v2.tls.reality_short_id.is_empty() {
                    params.push(("sid".into(), v2.tls.reality_short_id.clone()));
                }
            } else if v2.tls.enabled {
                params.push(("security".into(), "tls".into()));
            } else {
                params.push(("security".into(), "none".into()));
            }
            if !v2.tls.server_name.is_empty() {
                params.push(("sni".into(), v2.tls.server_name.clone()));
            }
            if !v2.tls.utls_fingerprint.is_empty() && (v2.tls.enabled || v2.tls.reality_enabled) {
                params.push(("fp".into(), v2.tls.utls_fingerprint.clone()));
            }
            if !v2.tls.alpn.is_empty() {
                params.push(("alpn".into(), v2.tls.alpn.clone()));
            }
            if v2.tls.insecure {
                params.push(("allowInsecure".into(), "1".into()));
            }
            if !v2.transport.path.is_empty() {
                params.push(("path".into(), v2.transport.path.clone()));
            }
            if !v2.transport.host.is_empty() {
                params.push(("host".into(), v2.transport.host.clone()));
            }
            if !v2.transport.service_name.is_empty() {
                params.push(("serviceName".into(), v2.transport.service_name.clone()));
            }
            let qs: String = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!("vless://{}@{}:{}?{}#{}", v2.uuid, host, eff_port, qs, frag))
        }
        ProtocolMode::Vmess => {
            let obj = json!({
                "v": "2",
                "ps": name,
                "add": p.server,
                "port": eff_port.to_string(),
                "id": v2.uuid,
                "aid": v2.alter_id.to_string(),
                "scy": if v2.security.is_empty() { "auto" } else { &v2.security },
                "net": v2.transport.kind.wire_name(),
                "type": "none",
                "host": v2.transport.host,
                "path": if v2.transport.kind == TransportKind::Grpc { &v2.transport.service_name } else { &v2.transport.path },
                "tls": if v2.tls.enabled { "tls" } else { "" },
                "sni": v2.tls.server_name,
                "alpn": v2.tls.alpn,
                "fp": v2.tls.utls_fingerprint
            });
            let encoded = base64_encode_std(obj.to_string().as_bytes());
            Some(format!("vmess://{encoded}"))
        }
        ProtocolMode::Trojan => {
            let mut params = vec![("type".to_string(), v2.transport.kind.wire_name().to_string())];
            if v2.tls.reality_enabled {
                params.push(("security".into(), "reality".into()));
                params.push(("pbk".into(), v2.tls.reality_public_key.clone()));
                if !v2.tls.reality_short_id.is_empty() {
                    params.push(("sid".into(), v2.tls.reality_short_id.clone()));
                }
            } else if v2.tls.enabled {
                params.push(("security".into(), "tls".into()));
            } else {
                params.push(("security".into(), "none".into()));
            }
            if !v2.tls.server_name.is_empty() {
                params.push(("sni".into(), v2.tls.server_name.clone()));
            }
            if !v2.tls.alpn.is_empty() {
                params.push(("alpn".into(), v2.tls.alpn.clone()));
            }
            if !v2.tls.utls_fingerprint.is_empty() {
                params.push(("fp".into(), v2.tls.utls_fingerprint.clone()));
            }
            if v2.tls.insecure {
                params.push(("allowInsecure".into(), "1".into()));
            }
            if !v2.transport.path.is_empty() {
                params.push(("path".into(), v2.transport.path.clone()));
            }
            if !v2.transport.host.is_empty() {
                params.push(("host".into(), v2.transport.host.clone()));
            }
            if !v2.transport.service_name.is_empty() {
                params.push(("serviceName".into(), v2.transport.service_name.clone()));
            }
            let qs: String = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!(
                "trojan://{}@{}:{}?{}#{}",
                percent_encode(&p.password),
                host,
                eff_port,
                qs,
                frag
            ))
        }
        ProtocolMode::Shadowsocks => {
            let ui = base64_encode_std(format!("{}:{}", p.ss_cipher, p.password).as_bytes());
            let plugin_qs = if !v2.ss_plugin.trim().is_empty() {
                let raw_pl = if v2.ss_plugin_opts.trim().is_empty() {
                    v2.ss_plugin.trim().to_string()
                } else {
                    format!("{};{}", v2.ss_plugin.trim(), v2.ss_plugin_opts.trim())
                };
                format!("?plugin={}", percent_encode(&raw_pl))
            } else {
                String::new()
            };
            Some(format!("ss://{ui}@{host}:{eff_port}{plugin_qs}#{frag}"))
        }
        ProtocolMode::Hysteria2 => {
            let mut params = Vec::new();
            if !v2.tls.server_name.is_empty() {
                params.push(format!("sni={}", percent_encode(&v2.tls.server_name)));
            }
            if v2.tls.insecure {
                params.push("insecure=1".to_string());
            }
            if !v2.hy2_obfs.is_empty() {
                params.push(format!("obfs={}", percent_encode(&v2.hy2_obfs)));
                if !v2.hy2_obfs_password.is_empty() {
                    params.push(format!(
                        "obfs-password={}",
                        percent_encode(&v2.hy2_obfs_password)
                    ));
                }
            }
            if v2.hy2_up_mbps > 0 {
                params.push(format!("up={}", v2.hy2_up_mbps));
            }
            if v2.hy2_down_mbps > 0 {
                params.push(format!("down={}", v2.hy2_down_mbps));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            Some(format!(
                "hysteria2://{}@{}:{eff_port}{}#{}",
                percent_encode(&p.password),
                host,
                qs,
                frag
            ))
        }
        ProtocolMode::Tuic => {
            let mut params = vec![
                format!("congestion_control={}", percent_encode(&v2.tuic_congestion)),
                format!("udp_relay_mode={}", percent_encode(&v2.tuic_udp_relay_mode)),
            ];
            if !v2.tls.server_name.is_empty() {
                params.push(format!("sni={}", percent_encode(&v2.tls.server_name)));
            }
            if !v2.tls.alpn.is_empty() {
                params.push(format!("alpn={}", percent_encode(&v2.tls.alpn)));
            }
            if v2.tls.insecure {
                params.push("allow_insecure=1".to_string());
            }
            if v2.tuic_zero_rtt {
                params.push("reduce_rtt=1".to_string());
            }
            Some(format!(
                "tuic://{}:{}@{}:{eff_port}?{}#{}",
                percent_encode(&v2.uuid),
                percent_encode(&p.password),
                host,
                params.join("&"),
                frag
            ))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ Xray-core sidecar config

/// Build a valid Xray-core JSON configuration exposing a local loopback SOCKS5 inbound
/// that our master `sing-box` router chains into (enabling `XHTTP`/SplitHTTP, raw Xray JSON,
/// and Xray-specific Reality/sockopt features while preserving unified TUN, DNS, Adblock & Shaper).
pub fn build_xray_sidecar_config(
    profile: &Profile,
    socks_port: u16,
    cfg_path: &Path,
) -> Result<(), String> {
    let v2 = &profile.v2ray;

    let inbound = json!({
        "tag": "local-socks",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {
            "udp": true
        }
    });

    if profile.protocol == ProtocolMode::XrayRaw {
        let mut parsed: Value = serde_json::from_str(&v2.raw_json)
            .map_err(|e| format!("invalid raw Xray JSON: {e}"))?;
        if parsed.get("outbounds").is_some() {
            parsed["inbounds"] = json!([inbound]);
            parsed["log"] = json!({ "loglevel": "warning" });
        } else {
            // Treat as a single outbound object
            parsed = json!({
                "log": { "loglevel": "warning" },
                "inbounds": [inbound],
                "outbounds": [parsed, { "tag": "direct", "protocol": "freedom" }]
            });
        }
        let s = serde_json::to_string_pretty(&parsed).map_err(|e| e.to_string())?;
        return std::fs::write(cfg_path, s).map_err(|e| e.to_string());
    }

    let mut stream = json!({
        "network": v2.transport.kind.wire_name()
    });
    if v2.tls.reality_enabled {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "show": false,
            "fingerprint": if v2.tls.utls_fingerprint.is_empty() { "chrome" } else { &v2.tls.utls_fingerprint },
            "serverName": if v2.tls.server_name.is_empty() { &profile.server } else { &v2.tls.server_name },
            "publicKey": v2.tls.reality_public_key,
            "shortId": v2.tls.reality_short_id
        });
    } else if v2.tls.enabled || profile.protocol == ProtocolMode::Trojan {
        stream["security"] = json!("tls");
        let mut tls_obj = json!({
            "serverName": if v2.tls.server_name.is_empty() { &profile.server } else { &v2.tls.server_name },
            "allowInsecure": v2.tls.insecure
        });
        if !v2.tls.utls_fingerprint.is_empty() {
            tls_obj["fingerprint"] = json!(v2.tls.utls_fingerprint);
        }
        let alpns: Vec<String> = v2
            .tls
            .alpn
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !alpns.is_empty() {
            tls_obj["alpn"] = json!(alpns);
        }
        stream["tlsSettings"] = tls_obj;
    } else {
        stream["security"] = json!("none");
    }

    match v2.transport.kind {
        TransportKind::Ws => {
            let mut ws = json!({
                "path": if v2.transport.path.is_empty() { "/" } else { &v2.transport.path }
            });
            if !v2.transport.host.is_empty() {
                ws["headers"] = json!({ "Host": v2.transport.host });
            }
            stream["wsSettings"] = ws;
        }
        TransportKind::Grpc => {
            stream["grpcSettings"] = json!({
                "serviceName": v2.transport.service_name
            });
        }
        TransportKind::HttpUpgrade => {
            let mut hu = json!({
                "path": if v2.transport.path.is_empty() { "/" } else { &v2.transport.path }
            });
            if !v2.transport.host.is_empty() {
                hu["host"] = json!(v2.transport.host);
            }
            stream["httpupgradeSettings"] = hu;
        }
        TransportKind::Http => {
            let mut h2 = json!({
                "path": if v2.transport.path.is_empty() { "/" } else { &v2.transport.path }
            });
            if !v2.transport.host.is_empty() {
                let hosts: Vec<String> = v2
                    .transport
                    .host
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    h2["host"] = json!(hosts);
                }
            }
            stream["httpSettings"] = h2;
        }
        TransportKind::Xhttp => {
            let mut xh = json!({
                "path": if v2.transport.path.is_empty() { "/" } else { &v2.transport.path },
                "mode": if v2.transport.xhttp_mode.is_empty() { "auto" } else { &v2.transport.xhttp_mode }
            });
            if !v2.transport.host.is_empty() {
                xh["host"] = json!(v2.transport.host);
            }
            stream["xhttpSettings"] = xh;
        }
        _ => {}
    }

    let outbound = match profile.protocol {
        ProtocolMode::Vless => json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": profile.server,
                    "port": if profile.port > 0 { profile.port } else { 443 },
                    "users": [{
                        "id": v2.uuid,
                        "encryption": if v2.security.is_empty() || v2.security == "auto" { "none" } else { &v2.security },
                        "flow": v2.flow
                    }]
                }]
            },
            "streamSettings": stream
        }),
        ProtocolMode::Vmess => json!({
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": profile.server,
                    "port": if profile.port > 0 { profile.port } else { 443 },
                    "users": [{
                        "id": v2.uuid,
                        "alterId": v2.alter_id,
                        "security": if v2.security.is_empty() { "auto" } else { &v2.security }
                    }]
                }]
            },
            "streamSettings": stream
        }),
        ProtocolMode::Trojan => json!({
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": profile.server,
                    "port": if profile.port > 0 { profile.port } else { 443 },
                    "password": profile.password
                }]
            },
            "streamSettings": stream
        }),
        ProtocolMode::Shadowsocks => json!({
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": profile.server,
                    "port": if profile.port > 0 { profile.port } else { 8388 },
                    "method": if profile.ss_cipher.is_empty() { "chacha20-ietf-poly1305" } else { &profile.ss_cipher },
                    "password": profile.password
                }]
            },
            "streamSettings": stream
        }),
        _ => {
            return Err(format!(
                "protocol {:?} is not supported by Xray-core sidecar",
                profile.protocol
            ));
        }
    };

    let cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [inbound],
        "outbounds": [
            outbound,
            { "tag": "direct", "protocol": "freedom" }
        ]
    });
    let s = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    std::fs::write(cfg_path, s).map_err(|e| format!("cannot write xray config: {e}"))
}

// ------------------------------------------------------------------ Subscription fetcher

fn parse_subscription_userinfo(headers: &str) -> (u64, u64, u64, i64) {
    let mut upload = 0u64;
    let mut download = 0u64;
    let mut total = 0u64;
    let mut expire = 0i64;
    for line in headers.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("subscription-userinfo:") {
            for part in rest.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let v = v.trim();
                    match k.trim() {
                        "upload" => upload = v.parse().unwrap_or(0),
                        "download" => download = v.parse().unwrap_or(0),
                        "total" => total = v.parse().unwrap_or(0),
                        "expire" => expire = v.parse().unwrap_or(0),
                        _ => {}
                    }
                }
            }
        }
    }
    (upload, download, total, expire)
}

pub fn spawn_fetch_subscription(
    sub: Subscription,
) -> Receiver<Result<SubscriptionFetchResult, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let tmp = std::env::temp_dir();
        let hdr_path = tmp.join(format!("oc_sub_hdr_{}.txt", sub.id));
        let body_path = tmp.join(format!("oc_sub_body_{}.txt", sub.id));

        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "25",
            "-A",
            "sing-box/1.14 (OpenConnectClient)",
            "-D",
        ])
        .arg(&hdr_path)
        .arg("-o")
        .arg(&body_path)
        .arg(&sub.url);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }

        let res = match cmd.output() {
            Ok(out) if out.status.success() => {
                let hdrs = std::fs::read_to_string(&hdr_path).unwrap_or_default();
                let body = std::fs::read_to_string(&body_path).unwrap_or_default();
                let (upload_bytes, download_bytes, total_bytes, expire_ts) =
                    parse_subscription_userinfo(&hdrs);
                let mut nodes = parse_import_bundle(&body);
                for (_, prof) in &mut nodes {
                    prof.group = Some(sub.name.clone());
                    prof.subscription_id = Some(sub.id.clone());
                }
                if nodes.is_empty() {
                    Err(format!(
                        "Subscription '{}' returned no recognizable V2Ray/Xray/SS/WG nodes.",
                        sub.name
                    ))
                } else {
                    Ok(SubscriptionFetchResult {
                        sub_id: sub.id,
                        sub_name: sub.name,
                        nodes,
                        upload_bytes,
                        download_bytes,
                        total_bytes,
                        expire_ts,
                        fetched_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                    })
                }
            }
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(if msg.is_empty() {
                    format!("Failed to download subscription '{}'.", sub.name)
                } else {
                    format!("Subscription '{}': {msg}", sub.name)
                })
            }
            Err(e) => Err(format!("Cannot run curl: {e}")),
        };

        let _ = std::fs::remove_file(&hdr_path);
        let _ = std::fs::remove_file(&body_path);
        let _ = tx.send(res);
    });
    rx
}

// ------------------------------------------------------------------ Latency tester

pub fn test_tcp_latency(server: &str, port: u16, timeout: Duration) -> Option<u32> {
    let host = server.trim();
    if host.is_empty() {
        return None;
    }
    let clean_host = host
        .strip_prefix("https://")
        .or_else(|| host.strip_prefix("http://"))
        .unwrap_or(host)
        .split('/')
        .next()
        .unwrap_or(host);
    let (h, p) = if port > 0 {
        let (parsed_h, _) = split_host_port(clean_host, port)?;
        (parsed_h, port)
    } else {
        split_host_port(clean_host, 443)?
    };
    let addr: SocketAddr = (h.as_str(), p)
        .to_socket_addrs()
        .ok()?
        .next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some(start.elapsed().as_millis().max(1) as u32)
}

/// Test TCP reachability & RTT across multiple profiles in parallel background threads.
pub fn spawn_batch_latency_test(
    targets: Vec<(String, String, u16)>,
) -> Receiver<(String, Option<u32>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut handles = Vec::new();
        for (name, server, port) in targets {
            let tx_i = tx.clone();
            handles.push(std::thread::spawn(move || {
                let rtt = test_tcp_latency(&server, port, Duration::from_millis(2500));
                let _ = tx_i.send((name, rtt));
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    rx
}

/// Download latest Xray-core binary into `<bin_dir>/xray(.exe)` on demand via `curl` + PowerShell/unzip.
pub fn spawn_download_xray_core(bin_dir: std::path::PathBuf) -> Receiver<Result<String, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = std::fs::create_dir_all(&bin_dir);
        let asset = if cfg!(target_os = "windows") {
            "Xray-windows-64.zip"
        } else if cfg!(target_os = "macos") {
            if cfg!(target_arch = "aarch64") {
                "Xray-macos-arm64-v8a.zip"
            } else {
                "Xray-macos-64.zip"
            }
        } else if cfg!(target_arch = "aarch64") {
            "Xray-linux-arm64-v8a.zip"
        } else {
            "Xray-linux-64.zip"
        };
        let url = format!("https://github.com/XTLS/Xray-core/releases/latest/download/{asset}");
        let zip_path = std::env::temp_dir().join("oc_xray_download.zip");
        let extract_dir = std::env::temp_dir().join("oc_xray_extract");
        let _ = std::fs::remove_dir_all(&extract_dir);

        let mut cmd = Command::new("curl");
        cmd.args(["--silent", "--show-error", "--location", "--max-time", "120", "-o"])
            .arg(&zip_path)
            .arg(&url);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }

        let dl = cmd.output();
        match dl {
            Ok(out) if out.status.success() && zip_path.exists() => {}
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let _ = tx.send(Err(format!("Failed downloading Xray-core: {err}")));
                return;
            }
            Err(e) => {
                let _ = tx.send(Err(format!("Cannot run curl: {e}")));
                return;
            }
        }

        let bin_name = crate::platform::xray_binary_name();
        let dest = bin_dir.join(bin_name);
        let extracted = {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let ps = format!(
                    "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                    zip_path.display(),
                    extract_dir.display()
                );
                Command::new("powershell")
                    .args(["-NoProfile", "-Command", &ps])
                    .creation_flags(0x0800_0000)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                let _ = std::fs::create_dir_all(&extract_dir);
                Command::new("unzip")
                    .args(["-o"])
                    .arg(&zip_path)
                    .arg("-d")
                    .arg(&extract_dir)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                    || Command::new("bsdtar")
                        .args(["-xf"])
                        .arg(&zip_path)
                        .arg("-C")
                        .arg(&extract_dir)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                    || Command::new("python3")
                        .args(["-m", "zipfile", "-e"])
                        .arg(&zip_path)
                        .arg(&extract_dir)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
            }
        };

        let src_bin = extract_dir.join(bin_name);
        let res = if extracted && src_bin.exists() {
            match std::fs::copy(&src_bin, &dest) {
                Ok(_) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
                    }
                    Ok(format!("Installed Xray-core to {}", dest.display()))
                }
                Err(e) => Err(format!("Failed copying xray binary: {e}")),
            }
        } else {
            Err("Downloaded archive did not contain xray binary.".to_string())
        };

        let _ = std::fs::remove_file(&zip_path);
        let _ = std::fs::remove_dir_all(&extract_dir);
        let _ = tx.send(res);
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vision_uri_and_roundtrips() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AbCdEf123456&sid=a1b2c3&type=tcp#Singapore%20Reality";
        let (name, prof) = parse_share_link(uri).expect("should parse vless");
        assert_eq!(name, "Singapore Reality");
        assert_eq!(prof.protocol, ProtocolMode::Vless);
        assert_eq!(prof.server, "example.com");
        assert_eq!(prof.port, 443);
        assert_eq!(prof.v2ray.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(prof.v2ray.flow, "xtls-rprx-vision");
        assert!(prof.v2ray.tls.enabled);
        assert!(prof.v2ray.tls.reality_enabled);
        assert_eq!(prof.v2ray.tls.server_name, "www.microsoft.com");
        assert_eq!(prof.v2ray.tls.reality_public_key, "AbCdEf123456");
        assert_eq!(prof.v2ray.tls.reality_short_id, "a1b2c3");

        let exported = export_share_link(&name, &prof).expect("should export");
        let (name2, prof2) = parse_share_link(&exported).expect("should re-parse");
        assert_eq!(name2, name);
        assert_eq!(prof2.v2ray.uuid, prof.v2ray.uuid);
        assert_eq!(prof2.v2ray.tls.reality_public_key, "AbCdEf123456");
    }

    #[test]
    fn parses_vmess_trojan_hy2_tuic_and_ss() {
        let vmess_json = r#"{"v":"2","ps":"Tokyo WS","add":"jp.example.com","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}"#;
        let vmess_uri = format!("vmess://{}", base64_encode_std(vmess_json.as_bytes()));
        let (vn, vp) = parse_share_link(&vmess_uri).expect("vmess");
        assert_eq!(vn, "Tokyo WS");
        assert_eq!(vp.protocol, ProtocolMode::Vmess);
        assert_eq!(vp.v2ray.transport.kind, TransportKind::Ws);
        assert_eq!(vp.v2ray.transport.path, "/ws");
        assert!(vp.v2ray.tls.enabled);

        let trojan_uri = "trojan://secretpass@tr.example.com:8443?type=grpc&serviceName=mygrpc&sni=tr.example.com#Frankfurt%20Trojan";
        let (tn, tp) = parse_share_link(trojan_uri).expect("trojan");
        assert_eq!(tn, "Frankfurt Trojan");
        assert_eq!(tp.protocol, ProtocolMode::Trojan);
        assert_eq!(tp.password, "secretpass");
        assert_eq!(tp.v2ray.transport.kind, TransportKind::Grpc);
        assert_eq!(tp.v2ray.transport.service_name, "mygrpc");

        let hy2_uri = "hy2://hy2pass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&up=50&down=200#Fast%20HY2";
        let (hn, hp) = parse_share_link(hy2_uri).expect("hy2");
        assert_eq!(hn, "Fast HY2");
        assert_eq!(hp.protocol, ProtocolMode::Hysteria2);
        assert_eq!(hp.v2ray.hy2_obfs, "salamander");
        assert_eq!(hp.v2ray.hy2_down_mbps, 200);

        let tuic_uri = "tuic://12345678-1234-1234-1234-123456789abc:tuicpass@tu.example.com:443?sni=tu.example.com&congestion_control=bbr&alpn=h3#NL%20TUIC";
        let (un, up) = parse_share_link(tuic_uri).expect("tuic");
        assert_eq!(un, "NL TUIC");
        assert_eq!(up.protocol, ProtocolMode::Tuic);
        assert_eq!(up.v2ray.uuid, "12345678-1234-1234-1234-123456789abc");
        assert_eq!(up.password, "tuicpass");

        let ss_ui = base64_encode_std(b"aes-256-gcm:mysspass");
        let ss_uri = format!("ss://{ss_ui}@ss.example.com:8388#HK%20SS");
        let (sn, sp) = parse_share_link(&ss_uri).expect("ss");
        assert_eq!(sn, "HK SS");
        assert_eq!(sp.protocol, ProtocolMode::Shadowsocks);
        assert_eq!(sp.ss_cipher, "aes-256-gcm");
        assert_eq!(sp.password, "mysspass");
    }

    #[test]
    fn parses_base64_subscription_bundle_and_userinfo() {
        let raw_list = "trojan://p1@a.example.com:443#NodeA\nhy2://p2@b.example.com:443#NodeB\n";
        let b64 = base64_encode_std(raw_list.as_bytes());
        let bundle = parse_import_bundle(&b64);
        assert_eq!(bundle.len(), 2);
        assert_eq!(bundle[0].0, "NodeA");
        assert_eq!(bundle[1].0, "NodeB");

        let (up, dn, tot, exp) = parse_subscription_userinfo(
            "HTTP/2 200\r\nSubscription-Userinfo: upload=100; download=500; total=10000; expire=1800000000\r\n",
        );
        assert_eq!((up, dn, tot, exp), (100, 500, 10000, 1800000000));
    }

    #[test]
    fn parses_singbox_json_outbounds_and_wireguard_endpoint() {
        let sb_json = r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "Tokyo Reality",
                    "server": "jp.example.com",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.microsoft.com",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": { "enabled": true, "public_key": "PUBKEY123", "short_id": "a1b2" }
                    }
                },
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" }
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "Home WG",
                    "address": ["10.7.0.2/32"],
                    "private_key": "PRIVKEY",
                    "mtu": 1400,
                    "peers": [{
                        "address": "wg.example.com",
                        "port": 51820,
                        "public_key": "PEERPUB",
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                }
            ]
        }"#;
        let items = parse_import_bundle_named(sb_json, Some("config"), false);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, "Tokyo Reality");
        assert_eq!(items[0].1.protocol, ProtocolMode::Vless);
        assert!(items[0].1.v2ray.tls.reality_enabled);
        assert_eq!(items[0].1.v2ray.tls.reality_public_key, "PUBKEY123");
        assert_eq!(items[0].1.v2ray.tls.reality_short_id, "a1b2");

        assert_eq!(items[1].0, "Home WG");
        assert_eq!(items[1].1.protocol, ProtocolMode::WireGuard);
        assert_eq!(items[1].1.server, "wg.example.com");
        assert_eq!(items[1].1.port, 51820);
        assert_eq!(items[1].1.wg_private_key, "PRIVKEY");
        assert_eq!(items[1].1.wg_peer_public_key, "PEERPUB");
        assert_eq!(items[1].1.wg_mtu, 1400);
    }

    #[test]
    fn parses_xray_json_and_respects_raw_override() {
        let xray_json = "\u{feff}{\n\
            \"outbounds\": [\n\
                {\n\
                    \"tag\": \"proxy\",\n\
                    \"protocol\": \"vless\",\n\
                    \"settings\": {\n\
                        \"vnext\": [{\n\
                            \"address\": \"xhttp.example.com\",\n\
                            \"port\": 443,\n\
                            \"users\": [{ \"id\": \"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\", \"encryption\": \"none\" }]\n\
                        }]\n\
                    },\n\
                    \"streamSettings\": {\n\
                        \"network\": \"xhttp\",\n\
                        \"security\": \"tls\",\n\
                        \"tlsSettings\": { \"serverName\": \"cdn.example.com\", \"alpn\": [\"h2\"] },\n\
                        \"xhttpSettings\": { \"path\": \"/xh\", \"host\": \"cdn.example.com\", \"mode\": \"auto\" }\n\
                    }\n\
                },\n\
                { \"tag\": \"direct\", \"protocol\": \"freedom\" }\n\
            ]\n\
        }";
        // Structured parse uses filename stem because only one real proxy exists and "proxy" is generic
        let parsed = parse_import_bundle_named(xray_json, Some("germany-xhttp"), false);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "germany-xhttp");
        assert_eq!(parsed[0].1.protocol, ProtocolMode::Vless);
        assert_eq!(parsed[0].1.v2ray.transport.kind, TransportKind::Xhttp);
        assert_eq!(parsed[0].1.v2ray.transport.path, "/xh");
        assert_eq!(parsed[0].1.v2ray.engine_preference, CoreEnginePreference::XrayCore);

        // Single outbound with generic tag uses filename stem
        let single_xray = r#"{
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": "vm.example.com",
                    "port": 8443,
                    "users": [{ "id": "12345678-1234-1234-1234-123456789abc", "alterId": 0, "security": "auto" }]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "wsSettings": { "path": "/v2", "headers": { "Host": "ws.example.com" } }
            }
        }"#;
        let single = parse_import_bundle_named(single_xray, Some("office-vmess"), false);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].0, "office-vmess");
        assert_eq!(single[0].1.protocol, ProtocolMode::Vmess);
        assert_eq!(single[0].1.v2ray.transport.kind, TransportKind::Ws);
        assert_eq!(single[0].1.v2ray.transport.host, "ws.example.com");

        // Verbatim Raw Xray override (NekoBox Custom Config style)
        let raw_forced = parse_import_bundle_named(xray_json, Some("custom-xray"), true);
        assert_eq!(raw_forced.len(), 1);
        assert_eq!(raw_forced[0].0, "custom-xray");
        assert_eq!(raw_forced[0].1.protocol, ProtocolMode::XrayRaw);
        assert_eq!(raw_forced[0].1.server, "xhttp.example.com");
        assert!(raw_forced[0].1.v2ray.raw_json.contains("\"xhttpSettings\""));
    }

    #[test]
    fn parses_openconnect_backup_json() {
        let mut p = Profile::default();
        p.protocol = ProtocolMode::Trojan;
        p.server = "tr.backup.example".to_string();
        p.port = 443;
        p.password = "pw123".to_string();
        let backup = json!({
            "profiles": {
                "Backup Trojan": p
            }
        })
        .to_string();
        let items = parse_import_bundle_named(&backup, Some("backup"), false);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "Backup Trojan");
        assert_eq!(items[0].1.protocol, ProtocolMode::Trojan);
        assert_eq!(items[0].1.server, "tr.backup.example");
    }
}
