use serde::{Deserialize, Serialize};
use std::fmt;

/// Display & input unit for speed caps.
/// Defaults to `MBytesPerSec` / `KBytesPerSec` per user preference (`MB/s` & `KB/s`),
/// with `Mbps` available as an inline toggle in UI controls.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SpeedUnit {
    #[serde(alias = "kbps_bytes", alias = "KBps")]
    KBytesPerSec,
    #[default]
    #[serde(alias = "mbps_bytes", alias = "MBps")]
    MBytesPerSec,
    #[serde(alias = "mbps")]
    Mbps,
}

impl SpeedUnit {
    pub const ALL: [SpeedUnit; 3] = [
        SpeedUnit::KBytesPerSec,
        SpeedUnit::MBytesPerSec,
        SpeedUnit::Mbps,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::KBytesPerSec => "KB/s",
            Self::MBytesPerSec => "MB/s",
            Self::Mbps => "Mbps",
        }
    }

    pub fn to_bytes_per_sec(&self, val: f64) -> u64 {
        if !val.is_finite() || val <= 0.0 {
            return 0;
        }
        let bps = match self {
            Self::KBytesPerSec => val * 1024.0,
            Self::MBytesPerSec => val * 1024.0 * 1024.0,
            Self::Mbps => val * 125_000.0,
        };
        bps.round().max(1.0) as u64
    }

    pub fn from_bytes_per_sec(&self, bytes_per_sec: u64) -> f64 {
        if bytes_per_sec == 0 {
            return 0.0;
        }
        match self {
            Self::KBytesPerSec => bytes_per_sec as f64 / 1024.0,
            Self::MBytesPerSec => bytes_per_sec as f64 / (1024.0 * 1024.0),
            Self::Mbps => bytes_per_sec as f64 / 125_000.0,
        }
    }
}

/// Format an observed speed (stored internally in Mbps) according to user preference.
#[allow(dead_code)]
pub fn format_live_speed(mbps: f64, preferred: SpeedUnit) -> (String, &'static str) {
    match preferred {
        SpeedUnit::Mbps => {
            let s = if mbps >= 100.0 {
                format!("{mbps:.1}")
            } else {
                format!("{mbps:.2}")
            };
            (s, "Mbps")
        }
        SpeedUnit::KBytesPerSec | SpeedUnit::MBytesPerSec => {
            let bytes_per_sec = mbps * 125_000.0;
            if bytes_per_sec >= 1024.0 * 1024.0 {
                let mbs = bytes_per_sec / (1024.0 * 1024.0);
                let s = if mbs >= 100.0 {
                    format!("{mbs:.1}")
                } else {
                    format!("{mbs:.2}")
                };
                (s, "MB/s")
            } else {
                let kbs = bytes_per_sec / 1024.0;
                let s = if kbs >= 100.0 {
                    format!("{kbs:.0}")
                } else if kbs >= 10.0 {
                    format!("{kbs:.1}")
                } else {
                    format!("{kbs:.2}")
                };
                (s, "KB/s")
            }
        }
    }
}

pub fn format_compact_rate(bytes_per_sec: u64, unit: SpeedUnit) -> String {
    if bytes_per_sec == 0 {
        return "∞".to_string();
    }
    match unit {
        SpeedUnit::Mbps => {
            let v = SpeedUnit::Mbps.from_bytes_per_sec(bytes_per_sec);
            if v >= 10.0 {
                format!("{v:.0}Mbps")
            } else {
                format!("{v:.1}Mbps")
            }
        }
        SpeedUnit::KBytesPerSec | SpeedUnit::MBytesPerSec => {
            if bytes_per_sec >= 1024 * 1024 {
                let v = bytes_per_sec as f64 / (1024.0 * 1024.0);
                if (v - v.round()).abs() < 0.05 {
                    format!("{:.0}M", v)
                } else {
                    format!("{v:.1}M")
                }
            } else {
                let v = bytes_per_sec as f64 / 1024.0;
                format!("{v:.0}K")
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BandwidthLimit {
    pub enabled: bool,
    /// Download rate cap in bytes per second (`0` = unlimited).
    pub down_bytes_per_sec: u64,
    /// Upload rate cap in bytes per second (`0` = unlimited).
    pub up_bytes_per_sec: u64,
    pub display_unit: SpeedUnit,
    pub paused: bool,
}

impl BandwidthLimit {
    pub fn effective_down(&self) -> u64 {
        if self.enabled && !self.paused {
            self.down_bytes_per_sec
        } else {
            0
        }
    }

    pub fn effective_up(&self) -> u64 {
        if self.enabled && !self.paused {
            self.up_bytes_per_sec
        } else {
            0
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled && !self.paused && (self.down_bytes_per_sec > 0 || self.up_bytes_per_sec > 0)
    }

    pub fn badge(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        if self.down_bytes_per_sec == 0 && self.up_bytes_per_sec == 0 {
            return None;
        }
        if self.paused {
            return Some("LIMIT:PAUSED".to_string());
        }
        let mut parts = Vec::new();
        if self.down_bytes_per_sec > 0 {
            parts.push(format!(
                "↓{}",
                format_compact_rate(self.down_bytes_per_sec, self.display_unit)
            ));
        }
        if self.up_bytes_per_sec > 0 {
            parts.push(format!(
                "↑{}",
                format_compact_rate(self.up_bytes_per_sec, self.display_unit)
            ));
        }
        Some(parts.join(" "))
    }

    /// Combine two limits (e.g., profile cap + per-app cap), picking the tighter non-zero cap.
    pub fn tighter_of(&self, other: &Self) -> Self {
        let pick_min = |a: u64, b: u64| match (a, b) {
            (0, 0) => 0,
            (x, 0) | (0, x) => x,
            (x, y) => x.min(y),
        };
        let down = pick_min(self.effective_down(), other.effective_down());
        let up = pick_min(self.effective_up(), other.effective_up());
        Self {
            enabled: down > 0 || up > 0,
            down_bytes_per_sec: down,
            up_bytes_per_sec: up,
            display_unit: if other.enabled {
                other.display_unit
            } else {
                self.display_unit
            },
            paused: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    Auto,
    System,
    Cloudflare,
    CloudflareMalware,
    Quad9,
    AdGuard,
    Google,
    Custom,
}

impl DnsMode {
    pub const ALL: [DnsMode; 8] = [
        DnsMode::Auto,
        DnsMode::System,
        DnsMode::Cloudflare,
        DnsMode::CloudflareMalware,
        DnsMode::Quad9,
        DnsMode::AdGuard,
        DnsMode::Google,
        DnsMode::Custom,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "Auto (VPN/Profile)",
            Self::System => "System OS Default",
            Self::Cloudflare => "Cloudflare (1.1.1.1)",
            Self::CloudflareMalware => "Cloudflare Security",
            Self::Quad9 => "Quad9 (9.9.9.9)",
            Self::AdGuard => "AdGuard DNS",
            Self::Google => "Google DNS (8.8.8.8)",
            Self::Custom => "Custom",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::System => "SYSTEM",
            Self::Cloudflare => "1.1.1.1",
            Self::CloudflareMalware => "1.1.1.2",
            Self::Quad9 => "QUAD9",
            Self::AdGuard => "ADGUARD",
            Self::Google => "GOOGLE",
            Self::Custom => "CUSTOM",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    Udp,
    Tcp,
    #[default]
    DoH,
    DoT,
    DoQ,
}

impl DnsProtocol {
    pub const ALL: [DnsProtocol; 5] = [
        DnsProtocol::DoH,
        DnsProtocol::DoT,
        DnsProtocol::DoQ,
        DnsProtocol::Udp,
        DnsProtocol::Tcp,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::DoH => "DoH (HTTPS)",
            Self::DoT => "DoT (TLS)",
            Self::DoQ => "DoQ (QUIC)",
            Self::Udp => "Plain UDP",
            Self::Tcp => "Plain TCP",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedDns {
    pub primary_ip: String,
    pub secondary_ip: String,
    pub host: String,
    pub doh_path: String,
    pub protocol: DnsProtocol,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileDnsConfig {
    pub mode: DnsMode,
    pub protocol: DnsProtocol,
    pub primary: String,
    pub secondary: String,
    pub doh_url: String,
    pub bootstrap: String,
    pub prevent_leaks: bool,
    pub block_ipv6_leaks: bool,
    pub bypass_domains_use_direct_dns: bool,
}

impl Default for ProfileDnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Auto,
            protocol: DnsProtocol::DoH,
            primary: String::new(),
            secondary: String::new(),
            doh_url: String::new(),
            bootstrap: "1.1.1.1".to_string(),
            prevent_leaks: true,
            block_ipv6_leaks: true,
            bypass_domains_use_direct_dns: true,
        }
    }
}

impl ProfileDnsConfig {
    pub fn resolve(&self, fallback_wg_dns: &str) -> ResolvedDns {
        match self.mode {
            DnsMode::Auto => {
                let first = fallback_wg_dns
                    .split(',')
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                    .unwrap_or("1.1.1.1");
                ResolvedDns {
                    primary_ip: first.to_string(),
                    secondary_ip: "8.8.8.8".to_string(),
                    host: first.to_string(),
                    doh_path: "/dns-query".to_string(),
                    protocol: DnsProtocol::Udp,
                }
            }
            DnsMode::System => ResolvedDns {
                primary_ip: String::new(),
                secondary_ip: String::new(),
                host: String::new(),
                doh_path: String::new(),
                protocol: DnsProtocol::Udp,
            },
            DnsMode::Cloudflare => ResolvedDns {
                primary_ip: "1.1.1.1".to_string(),
                secondary_ip: "1.0.0.1".to_string(),
                host: "cloudflare-dns.com".to_string(),
                doh_path: "/dns-query".to_string(),
                protocol: self.protocol,
            },
            DnsMode::CloudflareMalware => ResolvedDns {
                primary_ip: "1.1.1.2".to_string(),
                secondary_ip: "1.0.0.2".to_string(),
                host: "security.cloudflare-dns.com".to_string(),
                doh_path: "/dns-query".to_string(),
                protocol: self.protocol,
            },
            DnsMode::Quad9 => ResolvedDns {
                primary_ip: "9.9.9.9".to_string(),
                secondary_ip: "149.112.112.112".to_string(),
                host: "dns.quad9.net".to_string(),
                doh_path: "/dns-query".to_string(),
                protocol: self.protocol,
            },
            DnsMode::AdGuard => ResolvedDns {
                primary_ip: "94.140.14.14".to_string(),
                secondary_ip: "94.140.15.15".to_string(),
                host: "dns.adguard-dns.com".to_string(),
                doh_path: "/dns-query".to_string(),
                protocol: self.protocol,
            },
            DnsMode::Google => ResolvedDns {
                primary_ip: "8.8.8.8".to_string(),
                secondary_ip: "8.8.4.4".to_string(),
                host: "dns.google".to_string(),
                doh_path: "/dns-query".to_string(),
                protocol: self.protocol,
            },
            DnsMode::Custom => {
                let raw_p = if !self.primary.trim().is_empty() {
                    self.primary.trim().to_string()
                } else {
                    "1.1.1.1".to_string()
                };
                let url_source = if !self.doh_url.trim().is_empty() {
                    Some(self.doh_url.trim())
                } else if raw_p.starts_with("https://")
                    || raw_p.starts_with("http://")
                    || raw_p.starts_with("tls://")
                    || raw_p.starts_with("quic://")
                {
                    Some(raw_p.as_str())
                } else {
                    None
                };
                let (host, doh_path) = if let Some(u) = url_source {
                    parse_doh_host_and_path(u, "1.1.1.1")
                } else {
                    (raw_p.clone(), "/dns-query".to_string())
                };
                let primary_ip = if raw_p.starts_with("https://")
                    || raw_p.starts_with("http://")
                    || raw_p.starts_with("tls://")
                    || raw_p.starts_with("quic://")
                {
                    host.clone()
                } else {
                    raw_p
                };
                ResolvedDns {
                    primary_ip,
                    secondary_ip: self.secondary.trim().to_string(),
                    host,
                    doh_path,
                    protocol: self.protocol,
                }
            }
        }
    }

    pub fn needs_singbox_dns(&self) -> bool {
        self.mode != DnsMode::Auto
            && self.mode != DnsMode::System
            && matches!(self.protocol, DnsProtocol::DoH | DnsProtocol::DoT | DnsProtocol::DoQ)
    }

    pub fn static_servers(&self) -> Vec<String> {
        let res = self.resolve("");
        let mut out = Vec::new();
        if !res.primary_ip.is_empty() && res.primary_ip.parse::<std::net::IpAddr>().is_ok() {
            out.push(res.primary_ip);
        }
        if !res.secondary_ip.is_empty() && res.secondary_ip.parse::<std::net::IpAddr>().is_ok() {
            out.push(res.secondary_ip);
        }
        out
    }
}

fn parse_doh_host_and_path(url: &str, fallback_host: &str) -> (String, String) {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .or_else(|| url.trim().strip_prefix("tls://"))
        .or_else(|| url.trim().strip_prefix("quic://"))
        .unwrap_or(url.trim());
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, rest)) => (hp, format!("/{rest}")),
        None => (stripped, "/dns-query".to_string()),
    };
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']')
            .map(|(h, _)| h)
            .unwrap_or(fallback_host)
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or(fallback_host)
    } else {
        host_port
    };
    let clean_host = if host.trim().is_empty() {
        fallback_host
    } else {
        host.trim()
    };
    (clean_host.to_string(), path)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdblockLevel {
    #[default]
    Off,
    Standard,
    Strict,
    Custom,
}

#[allow(dead_code)]
impl AdblockLevel {
    pub const ALL: [AdblockLevel; 4] = [
        AdblockLevel::Off,
        AdblockLevel::Standard,
        AdblockLevel::Strict,
        AdblockLevel::Custom,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Standard => "Standard",
            Self::Strict => "Strict",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileAdblockConfig {
    pub enabled: bool,
    pub level: AdblockLevel,
    pub block_trackers: bool,
    pub block_malware: bool,
    pub custom_lists: Vec<String>,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
}

impl Default for ProfileAdblockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            level: AdblockLevel::Standard,
            block_trackers: true,
            block_malware: true,
            custom_lists: Vec::new(),
            allowlist: Vec::new(),
            denylist: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SplitMode {
    #[default]
    AllVpn,
    BypassSelected,
    OnlySelected,
}

#[allow(dead_code)]
impl SplitMode {
    pub const ALL: [SplitMode; 3] = [
        SplitMode::AllVpn,
        SplitMode::BypassSelected,
        SplitMode::OnlySelected,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::AllVpn => "All VPN Traffic",
            Self::BypassSelected => "Bypass Selected",
            Self::OnlySelected => "Only Selected",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileSplitConfig {
    pub mode: SplitMode,
    pub bypass_lan: bool,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub geo_rulesets: Vec<String>,
}

impl Default for ProfileSplitConfig {
    fn default() -> Self {
        Self {
            mode: SplitMode::AllVpn,
            bypass_lan: true,
            domains: Vec::new(),
            cidrs: Vec::new(),
            geo_rulesets: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppRouteAction {
    #[default]
    Default,
    Vpn,
    Direct,
    Block,
}

#[allow(dead_code)]
impl AppRouteAction {
    pub const ALL: [AppRouteAction; 4] = [
        AppRouteAction::Default,
        AppRouteAction::Vpn,
        AppRouteAction::Direct,
        AppRouteAction::Block,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Default => "Follow Default",
            Self::Vpn => "Always VPN",
            Self::Direct => "Direct Bypass",
            Self::Block => "Block App",
        }
    }
}

/// Default route target in Multi-Profile routing mode.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "profile", rename_all = "snake_case")]
pub enum DefaultRoute {
    /// Route unmatched apps via the active primary tunnel (first/selected connected profile).
    #[default]
    ActivePrimary,
    /// Route unmatched apps via a specific named profile.
    Profile(String),
    /// Route unmatched apps directly (only explicitly assigned apps use tunnels).
    Direct,
}

impl DefaultRoute {
    pub fn label(&self, active_primary: Option<&str>) -> String {
        match self {
            Self::ActivePrimary => match active_primary {
                Some(p) if !p.is_empty() => format!("Auto ({p})"),
                _ => "Auto (Active)".to_string(),
            },
            Self::Profile(p) => p.clone(),
            Self::Direct => "Direct (Bypass)".to_string(),
        }
    }
}

/// Single unambiguous route target for an application in the unified routing table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ResolvedAppTarget {
    Default,
    Direct,
    Block,
    Profile(String),
}

#[allow(dead_code)]
impl ResolvedAppTarget {
    pub fn short_label(&self) -> String {
        match self {
            Self::Default => "DEFAULT".to_string(),
            Self::Direct => "DIRECT".to_string(),
            Self::Block => "BLOCK".to_string(),
            Self::Profile(p) => {
                if p.chars().count() > 14 {
                    let s: String = p.chars().take(13).collect();
                    format!("{s}…")
                } else {
                    p.clone()
                }
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppPolicy {
    pub route: AppRouteAction,
    pub target_profile: Option<String>,
    pub bandwidth: BandwidthLimit,
    pub custom_dns: Option<String>,
    pub adblock_override: Option<bool>,
    pub force_ipv4: bool,
    pub exe_path: Option<String>,
}

impl AppPolicy {
    pub fn is_noop(&self) -> bool {
        self.route == AppRouteAction::Default
            && self.target_profile.as_deref().unwrap_or("").is_empty()
            && !self.bandwidth.is_active()
            && !(self.bandwidth.enabled
                && (self.bandwidth.down_bytes_per_sec > 0 || self.bandwidth.up_bytes_per_sec > 0))
            && self.custom_dns.as_deref().unwrap_or("").is_empty()
            && self.adblock_override.is_none()
            && !self.force_ipv4
    }

    pub fn resolved_target(&self) -> ResolvedAppTarget {
        match self.route {
            AppRouteAction::Block => ResolvedAppTarget::Block,
            AppRouteAction::Direct => ResolvedAppTarget::Direct,
            AppRouteAction::Vpn => match self.target_profile.as_deref().map(str::trim) {
                Some(tp) if !tp.is_empty() => ResolvedAppTarget::Profile(tp.to_string()),
                _ => ResolvedAppTarget::Default,
            },
            AppRouteAction::Default => match self.target_profile.as_deref().map(str::trim) {
                Some(tp) if !tp.is_empty() => ResolvedAppTarget::Profile(tp.to_string()),
                _ => ResolvedAppTarget::Default,
            },
        }
    }

    pub fn apply_target(&mut self, target: ResolvedAppTarget) {
        match target {
            ResolvedAppTarget::Default => {
                self.route = AppRouteAction::Default;
                self.target_profile = None;
            }
            ResolvedAppTarget::Direct => {
                self.route = AppRouteAction::Direct;
                self.target_profile = None;
            }
            ResolvedAppTarget::Block => {
                self.route = AppRouteAction::Block;
                self.target_profile = None;
            }
            ResolvedAppTarget::Profile(name) => {
                self.route = AppRouteAction::Vpn;
                self.target_profile = Some(name);
            }
        }
    }

    pub fn status_badges(&self) -> Vec<(String, PolicyBadgeKind)> {
        let mut out = Vec::new();
        match self.route {
            AppRouteAction::Direct => out.push(("BYPASS".to_string(), PolicyBadgeKind::Warn)),
            AppRouteAction::Vpn => out.push(("VPN".to_string(), PolicyBadgeKind::Accent)),
            AppRouteAction::Block => out.push(("BLOCK".to_string(), PolicyBadgeKind::Danger)),
            AppRouteAction::Default => {}
        }
        if let Some(ref prof) = self.target_profile {
            if !prof.is_empty() {
                let short: String = prof.chars().take(10).collect();
                out.push((format!("-> {short}"), PolicyBadgeKind::Accent));
            }
        }
        if let Some(b) = self.bandwidth.badge() {
            let kind = if self.bandwidth.paused {
                PolicyBadgeKind::Muted
            } else {
                PolicyBadgeKind::Tx
            };
            out.push((b, kind));
        }
        if let Some(ref dns) = self.custom_dns {
            if !dns.trim().is_empty() {
                out.push(("DNS".to_string(), PolicyBadgeKind::Info));
            }
        }
        match self.adblock_override {
            Some(true) => out.push(("AD-BLK".to_string(), PolicyBadgeKind::Ok)),
            Some(false) => out.push(("NO-AD".to_string(), PolicyBadgeKind::Muted)),
            None => {}
        }
        if self.force_ipv4 {
            out.push(("IPv4".to_string(), PolicyBadgeKind::Info));
        }
        out
    }
}

/// Unified single-source-of-truth routing policy for Multi-Profile mode.
/// Each application maps to at most one rule (`Default`, `Direct`, `Block`, or `Profile(name)`),
/// eliminating scattered per-profile ownership locks and cross-profile mutations.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RoutingPolicy {
    pub default_route: DefaultRoute,
    pub app_rules: std::collections::BTreeMap<String, AppPolicy>,
}

impl RoutingPolicy {
    pub fn get(&self, exe: &str) -> Option<&AppPolicy> {
        let key = normalize_app_key(exe);
        self.app_rules.get(&key).or_else(|| {
            self.app_rules
                .iter()
                .find(|(k, _)| normalize_app_key(k) == key)
                .map(|(_, v)| v)
        })
    }

    pub fn effective_target(&self, exe: &str) -> ResolvedAppTarget {
        self.get(exe)
            .map(AppPolicy::resolved_target)
            .unwrap_or(ResolvedAppTarget::Default)
    }

    pub fn set(&mut self, exe: &str, policy: AppPolicy) {
        let key = normalize_app_key(exe);
        if key.is_empty() || is_internal_vpn_process(&key) {
            return;
        }
        let stale: Vec<String> = self
            .app_rules
            .keys()
            .filter(|k| *k != &key && normalize_app_key(k) == key)
            .cloned()
            .collect();
        for s in stale {
            self.app_rules.remove(&s);
        }
        if policy.is_noop() {
            self.app_rules.remove(&key);
        } else {
            self.app_rules.insert(key, policy);
        }
    }

    pub fn set_app_target(&mut self, exe: &str, target: ResolvedAppTarget) {
        let key = normalize_app_key(exe);
        if key.is_empty() || is_internal_vpn_process(&key) {
            return;
        }
        let mut pol = self.get(&key).cloned().unwrap_or_default();
        pol.apply_target(target);
        self.set(&key, pol);
    }

    pub fn remove(&mut self, exe: &str) -> bool {
        let key = normalize_app_key(exe);
        let stale: Vec<String> = self
            .app_rules
            .keys()
            .filter(|k| normalize_app_key(k) == key)
            .cloned()
            .collect();
        let had = !stale.is_empty();
        for s in stale {
            self.app_rules.remove(&s);
        }
        had
    }

    pub fn rename_profile(&mut self, old_name: &str, new_name: &str) {
        if old_name == new_name || new_name.trim().is_empty() {
            return;
        }
        if let DefaultRoute::Profile(ref mut p) = self.default_route {
            if p == old_name {
                *p = new_name.to_string();
            }
        }
        for pol in self.app_rules.values_mut() {
            if pol.target_profile.as_deref() == Some(old_name) {
                pol.target_profile = Some(new_name.to_string());
            }
        }
    }

    pub fn remove_profile(&mut self, name: &str) {
        if let DefaultRoute::Profile(ref p) = self.default_route {
            if p == name {
                self.default_route = DefaultRoute::ActivePrimary;
            }
        }
        let mut to_prune = Vec::new();
        for (k, pol) in self.app_rules.iter_mut() {
            if pol.target_profile.as_deref() == Some(name) {
                pol.target_profile = None;
                if pol.route == AppRouteAction::Vpn {
                    pol.route = AppRouteAction::Default;
                }
                if pol.is_noop() {
                    to_prune.push(k.clone());
                }
            }
        }
        for k in to_prune {
            self.app_rules.remove(&k);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyBadgeKind {
    Ok,
    Accent,
    Warn,
    Danger,
    Tx,
    Info,
    Muted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    #[default]
    Profile,
    Global,
}

impl fmt::Display for PolicyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile => write!(f, "This Profile"),
            Self::Global => write!(f, "All Profiles"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum HistoryFilter {
    #[default]
    AllProfiles,
    Profile(String),
    Archived,
}

impl HistoryFilter {
    pub fn label(&self) -> String {
        match self {
            Self::AllProfiles => "All Profiles".to_string(),
            Self::Profile(n) => n.clone(),
            Self::Archived => "Archived (Deleted)".to_string(),
        }
    }
}

/// Normalize executable / process names for case-insensitive rule lookup on Windows
/// and exact trimmed basename matching across OSes.
pub fn normalize_app_key(exe: &str) -> String {
    let base = std::path::Path::new(exe.trim())
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| exe.trim().to_string());
    #[cfg(windows)]
    {
        base.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        base
    }
}

/// Returns `true` for internal OpenConnect / sing-box / xray / setup binaries that should
/// never be exposed as user-toggleable or live-session applications.
pub fn is_internal_vpn_process(exe: &str) -> bool {
    let key = normalize_app_key(exe).to_ascii_lowercase();
    matches!(
        key.as_str(),
        "openconnect.exe"
            | "openconnect"
            | "openconnect-rs.exe"
            | "openconnect-rs"
            | "openconnect_core.exe"
            | "openconnect_core"
            | "sing-box.exe"
            | "sing-box"
            | "xray.exe"
            | "xray"
            | "openconnect-setup.exe"
    )
}

/// Format an internal Mbps throughput value into MB/s (`MiB/s` = `mbps * 125_000 / 1_048_576`).
pub fn format_throughput_mbs(mbps: f64) -> (String, &'static str) {
    let mbs = if mbps.is_finite() && mbps > 0.0 {
        (mbps * 125_000.0) / (1024.0 * 1024.0)
    } else {
        0.0
    };
    let formatted = if mbs >= 100.0 {
        format!("{mbs:.1}")
    } else if mbs >= 10.0 {
        format!("{mbs:.1}")
    } else {
        format!("{mbs:.2}")
    };
    (formatted, "MB/s")
}

/// Format an internal Mbps throughput value respecting user preferred unit (`MB/s`, `KB/s`, `Mbps`).
pub fn format_throughput(mbps: f64, preferred: SpeedUnit) -> (String, &'static str) {
    let val = if mbps.is_finite() && mbps > 0.0 { mbps } else { 0.0 };
    match preferred {
        SpeedUnit::Mbps => {
            let s = if val >= 100.0 {
                format!("{val:.1}")
            } else {
                format!("{val:.2}")
            };
            (s, "Mbps")
        }
        SpeedUnit::KBytesPerSec => {
            let kbs = (val * 125_000.0) / 1024.0;
            let s = if kbs >= 100.0 {
                format!("{kbs:.0}")
            } else if kbs >= 10.0 {
                format!("{kbs:.1}")
            } else {
                format!("{kbs:.2}")
            };
            (s, "KB/s")
        }
        SpeedUnit::MBytesPerSec => format_throughput_mbs(val),
    }
}

pub fn parse_list_lines(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        // Strip `#` comments BEFORE splitting on `,` so commas inside comments never become rules.
        let uncommented = line.split('#').next().unwrap_or("").trim();
        if uncommented.is_empty() {
            continue;
        }
        for part in uncommented.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed)) {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

pub fn format_list_lines(items: &[String]) -> String {
    items.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speed_unit_conversions_and_tighter_cap() {
        assert_eq!(SpeedUnit::MBytesPerSec.to_bytes_per_sec(2.0), 2 * 1024 * 1024);
        assert_eq!(SpeedUnit::KBytesPerSec.to_bytes_per_sec(500.0), 500 * 1024);
        assert_eq!(SpeedUnit::Mbps.to_bytes_per_sec(8.0), 1_000_000);
        assert!((SpeedUnit::Mbps.from_bytes_per_sec(1_000_000) - 8.0).abs() < 1e-6);

        let prof = BandwidthLimit {
            enabled: true,
            down_bytes_per_sec: 2_000_000,
            up_bytes_per_sec: 0,
            display_unit: SpeedUnit::MBytesPerSec,
            paused: false,
        };
        let app = BandwidthLimit {
            enabled: true,
            down_bytes_per_sec: 512_000,
            up_bytes_per_sec: 256_000,
            display_unit: SpeedUnit::KBytesPerSec,
            paused: false,
        };
        let merged = prof.tighter_of(&app);
        assert_eq!(merged.down_bytes_per_sec, 512_000);
        assert_eq!(merged.up_bytes_per_sec, 256_000);

        let paused_app = BandwidthLimit { paused: true, ..app };
        let merged2 = prof.tighter_of(&paused_app);
        assert_eq!(merged2.down_bytes_per_sec, 2_000_000);
        assert_eq!(merged2.up_bytes_per_sec, 0);
    }

    #[test]
    fn dns_presets_and_doh_url_parse() {
        let cfg = ProfileDnsConfig {
            mode: DnsMode::Quad9,
            protocol: DnsProtocol::DoT,
            ..Default::default()
        };
        let r = cfg.resolve("");
        assert_eq!(r.primary_ip, "9.9.9.9");
        assert_eq!(r.host, "dns.quad9.net");

        let custom = ProfileDnsConfig {
            mode: DnsMode::Custom,
            protocol: DnsProtocol::DoH,
            primary: "45.90.28.0".into(),
            doh_url: "https://dns.nextdns.io/abc123".into(),
            ..Default::default()
        };
        let rc = custom.resolve("");
        assert_eq!(rc.host, "dns.nextdns.io");
        assert_eq!(rc.doh_path, "/abc123");
    }

    #[test]
    fn app_policy_badges_and_normalization() {
        assert_eq!(
            normalize_app_key(if cfg!(windows) { r"C:\Apps\Chrome.EXE" } else { "/usr/bin/chrome" }),
            if cfg!(windows) { "chrome.exe" } else { "chrome" }
        );
        let p = AppPolicy {
            route: AppRouteAction::Direct,
            bandwidth: BandwidthLimit {
                enabled: true,
                down_bytes_per_sec: 1024 * 1024,
                up_bytes_per_sec: 512 * 1024,
                display_unit: SpeedUnit::MBytesPerSec,
                paused: false,
            },
            custom_dns: Some("1.1.1.1".into()),
            adblock_override: Some(false),
            ..Default::default()
        };
        let badges: Vec<String> = p.status_badges().into_iter().map(|(s, _)| s).collect();
        assert!(badges.contains(&"BYPASS".to_string()));
        assert!(badges.contains(&"↓1M ↑512K".to_string()));
        assert!(badges.contains(&"DNS".to_string()));
        assert!(badges.contains(&"NO-AD".to_string()));
    }

    #[test]
    fn internal_vpn_process_filtering_and_mbs_throughput_format() {
        assert!(is_internal_vpn_process("OpenConnect.exe"));
        assert!(is_internal_vpn_process(r"C:\Program Files\OC\openconnect_core.exe"));
        assert!(is_internal_vpn_process("/usr/local/bin/sing-box"));
        assert!(is_internal_vpn_process("sing-box.EXE"));
        assert!(is_internal_vpn_process("openconnect-rs.exe"));
        assert!(is_internal_vpn_process("openconnect-rs"));
        assert!(is_internal_vpn_process("openconnect"));
        assert!(is_internal_vpn_process("openconnect_core"));
        assert!(is_internal_vpn_process("openconnect-setup.exe"));
        assert!(!is_internal_vpn_process("chrome.exe"));
        assert!(!is_internal_vpn_process("telegram.exe"));

        assert_eq!(format_throughput_mbs(8.0), ("0.95".to_string(), "MB/s"));
        assert_eq!(format_throughput_mbs(16.0), ("1.91".to_string(), "MB/s"));
        assert_eq!(format_throughput_mbs(0.0), ("0.00".to_string(), "MB/s"));
        assert_eq!(format_throughput_mbs(100.0), ("11.9".to_string(), "MB/s"));
        assert_eq!(format_throughput_mbs(1000.0), ("119.2".to_string(), "MB/s"));
    }
}

