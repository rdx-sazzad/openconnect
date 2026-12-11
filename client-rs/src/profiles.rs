use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::policy::{
    AdblockLevel, AppPolicy, AppRouteAction, BandwidthLimit, DnsMode, ProfileAdblockConfig,
    ProfileDnsConfig, ProfileSplitConfig, ResolvedDns, SplitMode, is_internal_vpn_process,
    normalize_app_key,
};
use crate::store::data_dir;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolMode {
    OpenConnect,
    WireGuard,
    Vless,
    Vmess,
    Trojan,
    Hysteria2,
    Tuic,
    Shadowsocks,
    Socks5,
    Socks4,
    Http,
    XrayRaw,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ProtocolGroup {
    Vpn,
    V2Ray,
    Proxy,
}

impl ProtocolGroup {
    #[allow(dead_code)]
    pub const ALL: [ProtocolGroup; 3] = [
        ProtocolGroup::Vpn,
        ProtocolGroup::V2Ray,
        ProtocolGroup::Proxy,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Vpn => "VPN",
            Self::V2Ray => "V2RAY / XRAY",
            Self::Proxy => "PROXY",
        }
    }
}

impl Default for ProtocolMode {
    fn default() -> Self {
        Self::OpenConnect
    }
}

impl ProtocolMode {
    #[allow(dead_code)]
    pub const ALL: [ProtocolMode; 12] = [
        ProtocolMode::OpenConnect,
        ProtocolMode::WireGuard,
        ProtocolMode::Vless,
        ProtocolMode::Vmess,
        ProtocolMode::Trojan,
        ProtocolMode::Hysteria2,
        ProtocolMode::Tuic,
        ProtocolMode::Shadowsocks,
        ProtocolMode::Socks5,
        ProtocolMode::Socks4,
        ProtocolMode::Http,
        ProtocolMode::XrayRaw,
    ];

    pub fn for_group(group: ProtocolGroup) -> &'static [ProtocolMode] {
        match group {
            ProtocolGroup::Vpn => &[ProtocolMode::OpenConnect, ProtocolMode::WireGuard],
            ProtocolGroup::V2Ray => &[
                ProtocolMode::Vless,
                ProtocolMode::Vmess,
                ProtocolMode::Trojan,
                ProtocolMode::Hysteria2,
                ProtocolMode::Tuic,
                ProtocolMode::Shadowsocks,
                ProtocolMode::XrayRaw,
            ],
            ProtocolGroup::Proxy => &[ProtocolMode::Socks5, ProtocolMode::Socks4, ProtocolMode::Http],
        }
    }

    pub fn group(&self) -> ProtocolGroup {
        match self {
            Self::OpenConnect | Self::WireGuard => ProtocolGroup::Vpn,
            Self::Vless
            | Self::Vmess
            | Self::Trojan
            | Self::Hysteria2
            | Self::Tuic
            | Self::Shadowsocks
            | Self::XrayRaw => ProtocolGroup::V2Ray,
            Self::Socks5 | Self::Socks4 | Self::Http => ProtocolGroup::Proxy,
        }
    }

    #[allow(dead_code)]
    pub fn is_v2ray_ecosystem(&self) -> bool {
        self.group() == ProtocolGroup::V2Ray
    }

    pub fn default_port(&self) -> u16 {
        match self {
            Self::OpenConnect => 443,
            Self::WireGuard => 51820,
            Self::Vless | Self::Vmess | Self::Trojan | Self::Hysteria2 | Self::Tuic | Self::XrayRaw => 443,
            Self::Shadowsocks => 8388,
            Self::Socks5 | Self::Socks4 => 1080,
            Self::Http => 8080,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::OpenConnect => "OPENCONNECT",
            Self::WireGuard => "WIREGUARD",
            Self::Vless => "VLESS",
            Self::Vmess => "VMESS",
            Self::Trojan => "TROJAN",
            Self::Hysteria2 => "HYSTERIA2",
            Self::Tuic => "TUIC",
            Self::Shadowsocks => "SHADOWSOCKS",
            Self::Socks5 => "SOCKS5",
            Self::Socks4 => "SOCKS4",
            Self::Http => "HTTP PROXY",
            Self::XrayRaw => "XRAY JSON",
        }
    }

    pub fn short_tag(&self) -> &'static str {
        match self {
            Self::OpenConnect => "OC",
            Self::WireGuard => "WG",
            Self::Vless => "VL",
            Self::Vmess => "VM",
            Self::Trojan => "TR",
            Self::Hysteria2 => "HY2",
            Self::Tuic => "TUC",
            Self::Shadowsocks => "SS",
            Self::Socks5 => "S5",
            Self::Socks4 => "S4",
            Self::Http => "HTTP",
            Self::XrayRaw => "XR",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    /// Stable profile identifier preserved across renames.
    #[serde(default)]
    pub id: String,
    /// Optional sidebar folder / subscription group name.
    #[serde(default)]
    pub group: Option<String>,
    /// Optional owning subscription ID (used when refreshing subscription nodes).
    #[serde(default)]
    pub subscription_id: Option<String>,

    #[serde(default)]
    pub protocol: ProtocolMode,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "def_mode")]
    pub mode: String,
    #[serde(default = "def_true")]
    pub no_dtls: bool,
    #[serde(default)]
    pub no_cert_check: bool,

    // WireGuard
    #[serde(default)]
    pub wg_private_key: String,
    #[serde(default)]
    pub wg_peer_public_key: String,
    #[serde(default)]
    pub wg_address: String,
    #[serde(default)]
    pub wg_dns: String,
    #[serde(default)]
    pub wg_allowed_ips: String,
    #[serde(default)]
    pub wg_preshared_key: String,
    #[serde(default)]
    pub wg_mtu: u16,

    // Shadowsocks
    #[serde(default)]
    pub ss_cipher: String,

    // V2Ray / Xray / sing-box composable settings (VLESS, VMess, Trojan, Hysteria2, TUIC, XrayRaw)
    #[serde(default)]
    pub v2ray: crate::v2ray::V2RayConfig,

    #[serde(default)]
    pub auto_connect: bool,

    // Per-profile DNS, Adblock, Split Tunnel, Default Speed Cap, and Per-App Rules
    #[serde(default)]
    pub dns: ProfileDnsConfig,
    #[serde(default)]
    pub adblock: ProfileAdblockConfig,
    #[serde(default)]
    pub split_tunnel: ProfileSplitConfig,
    #[serde(default)]
    pub default_bandwidth: BandwidthLimit,
    #[serde(default)]
    pub app_rules: BTreeMap<String, AppPolicy>,
    #[serde(default)]
    pub app_default_off: bool,
}

fn def_mode() -> String {
    "system".to_string()
}
fn def_true() -> bool {
    true
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            id: crate::v2ray::generate_short_id("prof"),
            group: None,
            subscription_id: None,
            protocol: ProtocolMode::OpenConnect,
            server: String::new(),
            port: 0,
            user: String::new(),
            password: String::new(),
            mode: def_mode(),
            no_dtls: true,
            no_cert_check: false,
            wg_private_key: String::new(),
            wg_peer_public_key: String::new(),
            wg_address: String::new(),
            wg_dns: "1.1.1.1".to_string(),
            wg_allowed_ips: "0.0.0.0/0".to_string(),
            wg_preshared_key: String::new(),
            wg_mtu: 1420,
            ss_cipher: "chacha20-ietf-poly1305".to_string(),
            v2ray: crate::v2ray::V2RayConfig::default(),
            auto_connect: false,
            dns: ProfileDnsConfig::default(),
            adblock: ProfileAdblockConfig::default(),
            split_tunnel: ProfileSplitConfig::default(),
            default_bandwidth: BandwidthLimit::default(),
            app_rules: BTreeMap::new(),
            app_default_off: false,
        }
    }
}

impl Profile {
    pub fn effective_port(&self) -> u16 {
        if self.port > 0 {
            self.port
        } else {
            self.protocol.default_port()
        }
    }

    pub fn resolved_dns(&self) -> ResolvedDns {
        self.dns.resolve(&self.wg_dns)
    }

    pub fn needs_xray_sidecar(&self) -> bool {
        self.v2ray.requires_xray_core(self.protocol)
    }

    pub fn get_app_policy(&self, exe: &str) -> Option<&AppPolicy> {
        let key = normalize_app_key(exe);
        self.app_rules
            .get(&key)
            .or_else(|| {
                self.app_rules
                    .iter()
                    .find(|(k, _)| normalize_app_key(k) == key)
                    .map(|(_, v)| v)
            })
            .or_else(|| {
                self.app_rules
                    .iter()
                    .find(|(k, _)| normalize_app_key(k).eq_ignore_ascii_case(&key))
                    .map(|(_, v)| v)
            })
    }

    pub fn set_app_policy(&mut self, exe: &str, policy: AppPolicy) {
        let key = normalize_app_key(exe);
        if key.is_empty() {
            return;
        }
        // Remove any legacy case-variant key before inserting normalized key
        let stale_keys: Vec<String> = self
            .app_rules
            .keys()
            .filter(|k| *k != &key && normalize_app_key(k) == key)
            .cloned()
            .collect();
        for sk in stale_keys {
            self.app_rules.remove(&sk);
        }
        if policy.is_noop() {
            self.app_rules.remove(&key);
        } else {
            self.app_rules.insert(key, policy);
        }
    }

    pub fn remove_app_policy(&mut self, exe: &str) {
        let key = normalize_app_key(exe);
        let stale_keys: Vec<String> = self
            .app_rules
            .keys()
            .filter(|k| normalize_app_key(k) == key)
            .cloned()
            .collect();
        for sk in stale_keys {
            self.app_rules.remove(&sk);
        }
    }

    /// Resolve effective policy for an app: profile rule overrides global rule.
    pub fn effective_app_policy(
        &self,
        exe: &str,
        global_rules: &BTreeMap<String, AppPolicy>,
    ) -> AppPolicy {
        if let Some(p) = self.get_app_policy(exe) {
            return p.clone();
        }
        let key = normalize_app_key(exe);
        global_rules
            .get(&key)
            .or_else(|| {
                global_rules
                    .iter()
                    .find(|(k, _)| normalize_app_key(k) == key)
                    .map(|(_, v)| v)
            })
            .or_else(|| {
                global_rules
                    .iter()
                    .find(|(k, _)| normalize_app_key(k).eq_ignore_ascii_case(&key))
                    .map(|(_, v)| v)
            })
            .cloned()
            .unwrap_or_default()
    }

    /// True if OpenConnect requires our sing-box + shaper router bridge instead of
    /// direct native Wintun-only routing.
    #[allow(dead_code)]
    pub fn requires_router_bridge(
        &self,
        global_rules: &BTreeMap<String, AppPolicy>,
        multi_profile: bool,
    ) -> bool {
        if self.protocol != ProtocolMode::OpenConnect {
            return true;
        }
        if multi_profile || self.app_default_off || self.default_bandwidth.is_active() {
            return true;
        }
        if (self.adblock.enabled && self.adblock.level != AdblockLevel::Off)
            || !self.adblock.denylist.is_empty()
        {
            return true;
        }
        if self.split_tunnel.mode != SplitMode::AllVpn || !self.split_tunnel.domains.is_empty() {
            return true;
        }
        if self.dns.needs_singbox_dns() {
            return true;
        }
        if self.app_rules.values().any(|r| !r.is_noop())
            || global_rules.values().any(|r| !r.is_noop())
        {
            return true;
        }
        false
    }

    pub fn has_custom_dns_override(&self) -> bool {
        self.dns.mode != DnsMode::Auto
    }
}

#[allow(dead_code)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MultiAppState {
    OnThisProfile,
    OffAvailable,
    LockedByOther(String),
}

#[allow(dead_code)]
fn is_non_app_summary(raw: &str, normalized: &str) -> bool {
    let r = raw.trim();
    r.eq_ignore_ascii_case("System / Network")
        || r.eq_ignore_ascii_case("System Idle")
        || normalized.is_empty()
        || is_internal_vpn_process(normalized)
        || normalized.eq_ignore_ascii_case("system idle")
}

/// Resolve an application's effective state on `selected_profile` in Single or Multi-Profile mode.
#[allow(dead_code)]
pub fn resolve_multi_app_state(
    exe: &str,
    selected_profile: &str,
    profiles: &BTreeMap<String, Profile>,
    global_rules: &BTreeMap<String, AppPolicy>,
    effective_primary: Option<&str>,
    multi_mode: bool,
) -> MultiAppState {
    let key = normalize_app_key(exe);
    if is_non_app_summary(exe, &key) {
        return MultiAppState::OffAvailable;
    }

    let global_pol = global_rules.get(&key).or_else(|| {
        global_rules
            .iter()
            .find(|(k, _)| normalize_app_key(k) == key)
            .map(|(_, v)| v)
    });
    let sel_prof = profiles.get(selected_profile);

    if multi_mode {
        // 1) Explicit Vpn ownership: global_rules with active target_profile first.
        if let Some(gp) = global_pol.filter(|p| p.route == AppRouteAction::Vpn) {
            if let Some(tp) = gp
                .target_profile
                .as_deref()
                .filter(|s| !s.is_empty() && profiles.contains_key(*s))
            {
                return if tp == selected_profile {
                    MultiAppState::OnThisProfile
                } else {
                    MultiAppState::LockedByOther(tp.to_string())
                };
            }
        }

        // Prefer selected_profile first if it explicitly routes via Vpn.
        if let Some(sp) = sel_prof {
            if let Some(pol) = sp.get_app_policy(&key).filter(|p| p.route == AppRouteAction::Vpn) {
                let owner = pol
                    .target_profile
                    .as_deref()
                    .filter(|s| !s.is_empty() && profiles.contains_key(*s))
                    .unwrap_or(selected_profile);
                return if owner == selected_profile {
                    MultiAppState::OnThisProfile
                } else {
                    MultiAppState::LockedByOther(owner.to_string())
                };
            }
        }

        // Scan other profiles for explicit Vpn ownership.
        for (pname, prof) in profiles {
            if pname == selected_profile {
                continue;
            }
            if let Some(pol) = prof.get_app_policy(&key).filter(|p| p.route == AppRouteAction::Vpn) {
                let owner = pol
                    .target_profile
                    .as_deref()
                    .filter(|s| !s.is_empty() && profiles.contains_key(*s))
                    .unwrap_or(pname.as_str());
                return if owner == selected_profile {
                    MultiAppState::OnThisProfile
                } else {
                    MultiAppState::LockedByOther(owner.to_string())
                };
            }
        }

        // Fallback: global_rules Vpn without target_profile.
        if let Some(gp) = global_pol.filter(|p| p.route == AppRouteAction::Vpn) {
            let owner = gp
                .target_profile
                .as_deref()
                .filter(|s| !s.is_empty() && profiles.contains_key(*s))
                .or(effective_primary)
                .unwrap_or(selected_profile);
            if owner != selected_profile {
                return MultiAppState::LockedByOther(owner.to_string());
            }
            if !sel_prof
                .and_then(|p| p.get_app_policy(&key))
                .is_some_and(|r| matches!(r.route, AppRouteAction::Direct | AppRouteAction::Block))
            {
                return MultiAppState::OnThisProfile;
            }
        }

        // 2) Explicit Direct or Block on selected_profile -> OffAvailable (even if app_default_off == false).
        if let Some(sp) = sel_prof {
            if let Some(pol) = sp.get_app_policy(&key) {
                if matches!(pol.route, AppRouteAction::Direct | AppRouteAction::Block) {
                    return MultiAppState::OffAvailable;
                }
            }
        }

        // 3) Unconfigured app in multi-mode: check if an active primary profile (!= selected) owns default traffic.
        if let Some(prim) = effective_primary {
            if prim != selected_profile {
                if let Some(prim_prof) = profiles.get(prim) {
                    let prim_direct_or_block = prim_prof
                        .get_app_policy(&key)
                        .is_some_and(|r| matches!(r.route, AppRouteAction::Direct | AppRouteAction::Block));
                    if !prim_prof.app_default_off
                        && prim_prof.split_tunnel.mode != SplitMode::OnlySelected
                        && !prim_direct_or_block
                    {
                        return MultiAppState::LockedByOther(prim.to_string());
                    }
                }
                return MultiAppState::OffAvailable;
            }
        }

        if sel_prof.is_some_and(|p| p.app_default_off || p.split_tunnel.mode == SplitMode::OnlySelected) {
            return MultiAppState::OffAvailable;
        }
        MultiAppState::OnThisProfile
    } else {
        // Single-profile mode: OnThisProfile unless Direct / Block / OnlySelected / app_default_off.
        if let Some(sp) = sel_prof {
            if let Some(pol) = sp.get_app_policy(&key) {
                return match pol.route {
                    AppRouteAction::Vpn => MultiAppState::OnThisProfile,
                    AppRouteAction::Direct | AppRouteAction::Block => MultiAppState::OffAvailable,
                    AppRouteAction::Default => {
                        if sp.app_default_off || sp.split_tunnel.mode == SplitMode::OnlySelected {
                            MultiAppState::OffAvailable
                        } else {
                            MultiAppState::OnThisProfile
                        }
                    }
                };
            }
        }
        if let Some(gp) = global_pol {
            match gp.route {
                AppRouteAction::Vpn => return MultiAppState::OnThisProfile,
                AppRouteAction::Direct | AppRouteAction::Block => return MultiAppState::OffAvailable,
                AppRouteAction::Default => {}
            }
        }
        if sel_prof.is_some_and(|p| p.app_default_off || p.split_tunnel.mode == SplitMode::OnlySelected) {
            MultiAppState::OffAvailable
        } else {
            MultiAppState::OnThisProfile
        }
    }
}

/// Assign `exe` exclusively to `target_profile` (`AppRouteAction::Vpn`), setting any
/// other profile that previously owned it to `AppRouteAction::Direct`.
#[allow(dead_code)]
pub fn assign_app_to_profile(
    exe: &str,
    target_profile: &str,
    profiles: &mut BTreeMap<String, Profile>,
    global_rules: &mut BTreeMap<String, AppPolicy>,
) {
    let key = normalize_app_key(exe);
    if is_non_app_summary(exe, &key) {
        return;
    }

    for (pname, prof) in profiles.iter_mut() {
        if pname == target_profile {
            continue;
        }
        if let Some(existing) = prof.get_app_policy(&key).cloned() {
            if existing.route == AppRouteAction::Vpn
                || existing.target_profile.as_deref() == Some(pname.as_str())
                || existing.target_profile.as_deref() == Some(target_profile)
            {
                let mut updated = existing;
                updated.route = AppRouteAction::Direct;
                updated.target_profile = None;
                prof.set_app_policy(&key, updated);
            }
        }
    }

    let global_stale_keys: Vec<String> = global_rules
        .keys()
        .filter(|k| normalize_app_key(k) == key)
        .cloned()
        .collect();
    for gk in global_stale_keys {
        if let Some(mut gp) = global_rules.remove(&gk) {
            if gp.route == AppRouteAction::Vpn || gp.target_profile.is_some() {
                gp.route = AppRouteAction::Default;
                gp.target_profile = None;
            }
            if !gp.is_noop() {
                global_rules.insert(key.clone(), gp);
            }
        }
    }

    if let Some(prof) = profiles.get_mut(target_profile) {
        let mut pol = prof.get_app_policy(&key).cloned().unwrap_or_default();
        pol.route = AppRouteAction::Vpn;
        pol.target_profile = Some(target_profile.to_string());
        prof.set_app_policy(&key, pol);
    }
}

#[allow(dead_code)]
pub fn turn_off_app_on_profile(
    exe: &str,
    profile_name: &str,
    profiles: &mut BTreeMap<String, Profile>,
    global_rules: &mut BTreeMap<String, AppPolicy>,
) {
    let key = normalize_app_key(exe);
    if is_non_app_summary(exe, &key) {
        return;
    }
    let global_stale: Vec<String> = global_rules
        .keys()
        .filter(|k| normalize_app_key(k) == key)
        .cloned()
        .collect();
    for gk in global_stale {
        if let Some(mut gp) = global_rules.remove(&gk) {
            let matches_prof = gp.target_profile.as_deref() == Some(profile_name)
                || gp.target_profile.as_deref().unwrap_or("").is_empty();
            if gp.route == AppRouteAction::Vpn && matches_prof {
                gp.route = AppRouteAction::Default;
                gp.target_profile = None;
            }
            if !gp.is_noop() {
                global_rules.insert(key.clone(), gp);
            }
        }
    }
    if let Some(prof) = profiles.get_mut(profile_name) {
        let mut pol = prof.get_app_policy(&key).cloned().unwrap_or_default();
        pol.route = AppRouteAction::Direct;
        pol.target_profile = None;
        prof.set_app_policy(&key, pol);
    }
}

/// Apply `TURN OFF ALL` (`ON`) on `profile_name`: sets all listed apps (plus existing rules on
/// `profile_name`) to `AppRouteAction::Direct` and sets `app_default_off = true`, leaving apps
/// locked by other profiles untouched.
#[allow(dead_code)]
pub fn turn_off_all_on_profile(
    profile_name: &str,
    listed_apps: &[String],
    profiles: &mut BTreeMap<String, Profile>,
    global_rules: &mut BTreeMap<String, AppPolicy>,
    effective_primary: Option<&str>,
    multi_mode: bool,
) {
    let mut candidates: Vec<String> = listed_apps.to_vec();
    if let Some(prof) = profiles.get(profile_name) {
        for k in prof.app_rules.keys() {
            candidates.push(k.clone());
        }
    }
    let to_disable: Vec<String> = candidates
        .into_iter()
        .filter(|exe| {
            !matches!(
                resolve_multi_app_state(
                    exe,
                    profile_name,
                    profiles,
                    global_rules,
                    effective_primary,
                    multi_mode,
                ),
                MultiAppState::LockedByOther(_)
            )
        })
        .collect();

    for exe in to_disable {
        turn_off_app_on_profile(&exe, profile_name, profiles, global_rules);
    }
    if let Some(prof) = profiles.get_mut(profile_name) {
        prof.app_default_off = true;
    }
}

/// Toggle `TURN OFF ALL` back `OFF`: freezes every currently listed app's exact ON/OFF state
/// (by pinning currently `OffAvailable` rows as explicit `Direct`), then sets `app_default_off = false`
/// so only brand-new future connecting apps default to `ON` again.
#[allow(dead_code)]
pub fn resume_default_on_for_new_apps(
    profile_name: &str,
    listed_apps: &[String],
    profiles: &mut BTreeMap<String, Profile>,
    global_rules: &mut BTreeMap<String, AppPolicy>,
    effective_primary: Option<&str>,
    multi_mode: bool,
) {
    let off_snapshot: Vec<String> = listed_apps
        .iter()
        .filter(|exe| {
            resolve_multi_app_state(
                exe,
                profile_name,
                profiles,
                global_rules,
                effective_primary,
                multi_mode,
            ) == MultiAppState::OffAvailable
        })
        .cloned()
        .collect();

    for exe in off_snapshot {
        turn_off_app_on_profile(&exe, profile_name, profiles, global_rules);
    }
    if let Some(prof) = profiles.get_mut(profile_name) {
        prof.app_default_off = false;
    }
}

pub struct Profiles {
    pub map: BTreeMap<String, Profile>,
    pub path: PathBuf,
}

impl Profiles {
    pub fn load() -> Self {
        let dir = data_dir();
        let path = dir.join("profiles.json");
        let mut map = BTreeMap::new();

        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<BTreeMap<String, Profile>>(&text) {
                map = parsed;
            } else if !text.trim().is_empty() {
                // Preserve unreadable/corrupt profiles.json instead of silently wiping user configs.
                let _ = std::fs::copy(&path, path.with_extension("json.corrupt.bak"));
            }
        }

        // Check adjacent folders or working directory if not found in data_dir
        if map.is_empty() {
            let candidates = [
                PathBuf::from("profiles.json"),
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("profiles.json")))
                    .unwrap_or_default(),
            ];
            for cand in candidates {
                if cand.as_os_str().is_empty() {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&cand) {
                    if let Ok(parsed) = serde_json::from_str::<BTreeMap<String, Profile>>(&text) {
                        map = parsed;
                        break;
                    }
                }
            }
        }

        if map.is_empty() {
            map.insert(
                "OpenConnect Default".to_string(),
                Profile {
                    protocol: ProtocolMode::OpenConnect,
                    mode: "system".to_string(),
                    no_dtls: false,
                    no_cert_check: false,
                    ..Default::default()
                },
            );
        }

        // Backfill stable profile IDs for any legacy profiles loaded without one.
        for prof in map.values_mut() {
            if prof.id.trim().is_empty() {
                prof.id = crate::v2ray::generate_short_id("prof");
            }
        }

        let this = Self { map, path };
        this.save();
        this
    }

    pub fn save(&self) {
        if let Ok(text) = serde_json::to_string_pretty(&self.map) {
            let _ = crate::store::atomic_write_file(&self.path, &text);
        }
    }

    pub fn unique_name(&self, desired: &str) -> String {
        let base = desired.trim();
        let base = if base.is_empty() { "Profile" } else { base };
        if !self.map.contains_key(base) {
            return base.to_string();
        }
        for i in 2..=999 {
            let cand = format!("{base} ({i})");
            if !self.map.contains_key(&cand) {
                return cand;
            }
        }
        format!("{base} ({})", crate::v2ray::generate_short_id("n"))
    }

    pub fn import_unique(&mut self, items: Vec<(String, Profile)>) -> Vec<String> {
        let mut added = Vec::new();
        for (raw_name, mut prof) in items {
            if prof.id.trim().is_empty() {
                prof.id = crate::v2ray::generate_short_id("prof");
            }
            let name = self.unique_name(&raw_name);
            self.map.insert(name.clone(), prof);
            added.push(name);
        }
        if !added.is_empty() {
            self.save();
        }
        added
    }

    /// Replace all nodes previously imported from `sub_id` with freshly fetched `nodes`,
    /// preserving any user-created standalone profiles and other subscriptions.
    pub fn sync_subscription(
        &mut self,
        sub_id: &str,
        sub_name: &str,
        nodes: Vec<(String, Profile)>,
    ) -> Vec<String> {
        self.map
            .retain(|_, p| p.subscription_id.as_deref() != Some(sub_id));
        let mut added = Vec::new();
        for (raw_name, mut prof) in nodes {
            if prof.id.trim().is_empty() {
                prof.id = crate::v2ray::generate_short_id("prof");
            }
            prof.group = Some(sub_name.to_string());
            prof.subscription_id = Some(sub_id.to_string());
            let name = self.unique_name(&raw_name);
            self.map.insert(name.clone(), prof);
            added.push(name);
        }
        self.save();
        added
    }

    pub fn remove_subscription_nodes(&mut self, sub_id: &str) -> usize {
        let before = self.map.len();
        self.map
            .retain(|_, p| p.subscription_id.as_deref() != Some(sub_id));
        let removed = before.saturating_sub(self.map.len());
        if self.map.is_empty() {
            self.map
                .insert("OpenConnect Default".to_string(), Profile::default());
        }
        if removed > 0 {
            self.save();
        }
        removed
    }

    pub fn remove(&mut self, name: &str) -> bool {
        if self.map.len() <= 1 {
            return false;
        }
        if self.map.remove(name).is_some() {
            self.save();
            true
        } else {
            false
        }
    }

    #[allow(dead_code)]
    pub fn names(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }

    pub fn names_for(&self, mode: ProtocolMode) -> Vec<String> {
        self.map
            .iter()
            .filter(|(_, p)| p.protocol == mode)
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn auto_connect_profile(&self) -> Option<String> {
        self.map
            .iter()
            .find(|(_, p)| p.auto_connect)
            .map(|(name, _)| name.clone())
    }

    pub fn auto_connect_profiles(&self) -> Vec<String> {
        self.map
            .iter()
            .filter(|(_, p)| p.auto_connect)
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub fn clear_auto_connect_except(&mut self, keep_name: &str) {
        for (name, prof) in self.map.iter_mut() {
            if name != keep_name {
                prof.auto_connect = false;
            }
        }
    }

    pub fn ensure_mode_profile(&mut self, mode: ProtocolMode) -> String {
        let list = self.names_for(mode);
        if let Some(first) = list.first() {
            return first.clone();
        }

        let (name, profile) = match mode {
            ProtocolMode::OpenConnect => (
                "OpenConnect Default".to_string(),
                Profile {
                    protocol: ProtocolMode::OpenConnect,
                    mode: "system".to_string(),
                    no_dtls: false,
                    no_cert_check: false,
                    ..Default::default()
                },
            ),
            ProtocolMode::WireGuard => (
                "WireGuard Default".to_string(),
                Profile {
                    protocol: ProtocolMode::WireGuard,
                    server: "192.0.2.1".to_string(),
                    port: 51820,
                    mode: "tun".to_string(),
                    wg_private_key: String::new(),
                    wg_peer_public_key: String::new(),
                    wg_address: "10.0.0.2/32".to_string(),
                    wg_dns: "1.1.1.1".to_string(),
                    wg_allowed_ips: "0.0.0.0/0".to_string(),
                    wg_mtu: 1420,
                    ..Default::default()
                },
            ),
            ProtocolMode::Vless => (
                "VLESS Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Vless,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Vmess => (
                "VMess Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Vmess,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Trojan => (
                "Trojan Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Trojan,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Hysteria2 => (
                "Hysteria2 Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Hysteria2,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Tuic => (
                "TUIC Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Tuic,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::XrayRaw => (
                "Xray JSON Default".to_string(),
                Profile {
                    protocol: ProtocolMode::XrayRaw,
                    port: 443,
                    mode: "tun".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Shadowsocks => (
                "Shadowsocks Default".to_string(),
                Profile {
                    protocol: ProtocolMode::Shadowsocks,
                    server: "192.0.2.1".to_string(),
                    port: 8388,
                    password: String::new(),
                    mode: "system".to_string(),
                    ss_cipher: "chacha20-ietf-poly1305".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Socks5 => (
                "SOCKS5 Proxy".to_string(),
                Profile {
                    protocol: ProtocolMode::Socks5,
                    server: "127.0.0.1".to_string(),
                    port: 1080,
                    mode: "system".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Socks4 => (
                "SOCKS4 Proxy".to_string(),
                Profile {
                    protocol: ProtocolMode::Socks4,
                    server: "127.0.0.1".to_string(),
                    port: 1080,
                    mode: "system".to_string(),
                    ..Default::default()
                },
            ),
            ProtocolMode::Http => (
                "HTTP Proxy".to_string(),
                Profile {
                    protocol: ProtocolMode::Http,
                    server: "127.0.0.1".to_string(),
                    port: 8080,
                    mode: "system".to_string(),
                    ..Default::default()
                },
            ),
        };

        self.map.insert(name.clone(), profile);
        self.save();
        name
    }

    pub fn parse_wg_conf(content: &str) -> Option<Profile> {
        let mut prof = Profile {
            protocol: ProtocolMode::WireGuard,
            mode: "tun".to_string(),
            wg_dns: String::new(),
            wg_allowed_ips: String::new(),
            wg_mtu: 1420,
            ..Default::default()
        };

        let mut in_interface = false;
        let mut in_peer = false;
        let mut peer_count = 0usize;

        let append_csv = |dst: &mut String, val: &str| {
            for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !dst.is_empty() {
                    dst.push_str(", ");
                }
                dst.push_str(part);
            }
        };

        for raw_line in content.lines() {
            let line = raw_line
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                if line.eq_ignore_ascii_case("[interface]") {
                    in_interface = true;
                    in_peer = false;
                } else if line.eq_ignore_ascii_case("[peer]") {
                    peer_count += 1;
                    in_peer = peer_count == 1;
                    in_interface = false;
                } else {
                    in_interface = false;
                    in_peer = false;
                }
                continue;
            }

            if let Some((key, val)) = line.split_once('=') {
                let k = key.trim().to_ascii_lowercase();
                let v = val.trim();
                if in_interface {
                    match k.as_str() {
                        "privatekey" => prof.wg_private_key = v.to_string(),
                        "address" => append_csv(&mut prof.wg_address, v),
                        "dns" => append_csv(&mut prof.wg_dns, v),
                        "mtu" => prof.wg_mtu = v.parse().unwrap_or(1420),
                        _ => {}
                    }
                } else if in_peer {
                    match k.as_str() {
                        "publickey" => prof.wg_peer_public_key = v.to_string(),
                        "presharedkey" => prof.wg_preshared_key = v.to_string(),
                        "allowedips" => append_csv(&mut prof.wg_allowed_ips, v),
                        "endpoint" => {
                            if let Some(rest) = v.strip_prefix('[') {
                                if let Some((h, after)) = rest.split_once(']') {
                                    prof.server = h.trim().to_string();
                                    prof.port = after
                                        .strip_prefix(':')
                                        .and_then(|p| p.parse().ok())
                                        .unwrap_or(51820);
                                }
                            } else if v.matches(':').count() == 1 {
                                if let Some((h, p)) = v.rsplit_once(':') {
                                    prof.server = h.trim().to_string();
                                    prof.port = p.trim().parse().unwrap_or(51820);
                                }
                            } else {
                                prof.server = v.to_string();
                                prof.port = 51820;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if prof.wg_dns.is_empty() {
            prof.wg_dns = "1.1.1.1".to_string();
        }
        if prof.wg_allowed_ips.is_empty() {
            prof.wg_allowed_ips = "0.0.0.0/0".to_string();
        }

        if !prof.wg_private_key.is_empty()
            && !prof.wg_peer_public_key.is_empty()
            && !prof.server.is_empty()
        {
            Some(prof)
        } else {
            None
        }
    }
}

pub fn has_auto_connect_profile() -> bool {
    Profiles::load().auto_connect_profile().is_some()
}

/// One-time migration from legacy scattered `Profile.app_rules` + `global_app_rules`
/// into the unified `RoutingPolicy` single source of truth.
pub fn migrate_legacy_routing_policy(
    profiles: &BTreeMap<String, Profile>,
    global_rules: &BTreeMap<String, AppPolicy>,
    primary_profile: &str,
    dst: &mut crate::policy::RoutingPolicy,
) {
    if !primary_profile.trim().is_empty() && profiles.contains_key(primary_profile) {
        dst.default_route = crate::policy::DefaultRoute::Profile(primary_profile.to_string());
    }
    for (exe, pol) in global_rules {
        if !pol.is_noop() {
            dst.set(exe, pol.clone());
        }
    }
    for (pname, prof) in profiles {
        if prof.app_default_off && Some(pname.as_str()) == Some(primary_profile) {
            dst.default_route = crate::policy::DefaultRoute::Direct;
        }
        for (exe, pol) in &prof.app_rules {
            if pol.is_noop() {
                continue;
            }
            if pol.route == AppRouteAction::Vpn {
                let mut migrated = pol.clone();
                if migrated.target_profile.as_deref().unwrap_or("").is_empty() {
                    migrated.target_profile = Some(pname.clone());
                }
                dst.set(exe, migrated);
            } else if dst.get(exe).is_none() {
                dst.set(exe, pol.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_auto_connect_defaults_false_and_roundtrips() {
        let legacy = r#"{"server":"1.2.3.4","user":"u","password":"p"}"#;
        let p: Profile = serde_json::from_str(legacy).unwrap();
        assert!(!p.auto_connect);

        let mut map = BTreeMap::new();
        map.insert(
            "A".to_string(),
            Profile {
                server: "a.example".into(),
                auto_connect: true,
                ..Default::default()
            },
        );
        map.insert(
            "B".to_string(),
            Profile {
                server: "b.example".into(),
                auto_connect: true,
                ..Default::default()
            },
        );
        let mut profiles = Profiles {
            map,
            path: std::env::temp_dir().join("oc_test_unused.json"),
        };
        assert_eq!(
            profiles.auto_connect_profiles(),
            vec!["A".to_string(), "B".to_string()]
        );
        profiles.clear_auto_connect_except("B");
        assert_eq!(profiles.auto_connect_profile().as_deref(), Some("B"));
        assert_eq!(profiles.auto_connect_profiles(), vec!["B".to_string()]);
        assert!(!profiles.map["A"].auto_connect);
    }

    #[test]
    fn profile_app_policy_precedence_and_bridge_detection() {
        let mut p = Profile {
            protocol: ProtocolMode::OpenConnect,
            server: "vpn.example".into(),
            ..Default::default()
        };
        let mut global = BTreeMap::new();
        global.insert(
            "chrome.exe".into(),
            AppPolicy {
                route: crate::policy::AppRouteAction::Direct,
                ..Default::default()
            },
        );
        assert!(p.requires_router_bridge(&global, false));
        assert_eq!(
            p.effective_app_policy("Chrome.EXE", &global).route,
            crate::policy::AppRouteAction::Direct
        );

        p.set_app_policy(
            "chrome.exe",
            AppPolicy {
                route: crate::policy::AppRouteAction::Vpn,
                ..Default::default()
            },
        );
        assert_eq!(
            p.effective_app_policy("chrome.exe", &global).route,
            crate::policy::AppRouteAction::Vpn
        );

        let clean = Profile::default();
        assert!(!clean.requires_router_bridge(&BTreeMap::new(), false));
        assert!(clean.requires_router_bridge(&BTreeMap::new(), true));

        let mut def_off = Profile::default();
        def_off.app_default_off = true;
        assert!(def_off.requires_router_bridge(&BTreeMap::new(), false));
    }

    #[test]
    fn multi_mode_app_state_switching_and_turn_off_all_semantics() {
        let mut profiles = BTreeMap::new();
        profiles.insert("Profile A".to_string(), Profile::default());
        profiles.insert("Profile B".to_string(), Profile::default());
        let mut global = BTreeMap::new();

        // Non-app summaries & internal binaries never lock
        assert_eq!(
            resolve_multi_app_state("System / Network", "Profile A", &profiles, &global, None, true),
            MultiAppState::OffAvailable
        );
        assert_eq!(
            resolve_multi_app_state("sing-box.exe", "Profile A", &profiles, &global, None, true),
            MultiAppState::OffAvailable
        );

        // 1) User turns telegram.exe ON in Profile A -> on Profile B it returns LockedByOther("Profile A")
        assign_app_to_profile("telegram.exe", "Profile A", &mut profiles, &mut global);
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OnThisProfile
        );
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile B", &profiles, &global, Some("Profile A"), true),
            MultiAppState::LockedByOther("Profile A".to_string())
        );

        // 2) Switching telegram.exe to Profile B sets Profile A Direct and Profile B Vpn(target=Profile B)
        assign_app_to_profile("telegram.exe", "Profile B", &mut profiles, &mut global);
        assert_eq!(
            profiles["Profile A"].get_app_policy("telegram.exe").unwrap().route,
            AppRouteAction::Direct
        );
        assert_eq!(
            profiles["Profile B"].get_app_policy("telegram.exe").unwrap().route,
            AppRouteAction::Vpn
        );
        assert_eq!(
            profiles["Profile B"]
                .get_app_policy("telegram.exe")
                .unwrap()
                .target_profile
                .as_deref(),
            Some("Profile B")
        );
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile B", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OnThisProfile
        );
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::LockedByOther("Profile B".to_string())
        );

        // 3) Clicking TURN OFF ALL (ON) on Profile A sets listed apps on Profile A to Direct and app_default_off = true,
        // leaving apps locked by Profile B untouched (LockedByOther("Profile B"))
        let listed = vec![
            "chrome.exe".to_string(),
            "discord.exe".to_string(),
            "telegram.exe".to_string(),
        ];
        turn_off_all_on_profile(
            "Profile A",
            &listed,
            &mut profiles,
            &mut global,
            Some("Profile A"),
            true,
        );
        assert!(profiles["Profile A"].app_default_off);
        assert_eq!(
            profiles["Profile A"].get_app_policy("chrome.exe").unwrap().route,
            AppRouteAction::Direct
        );
        assert_eq!(
            profiles["Profile A"].get_app_policy("discord.exe").unwrap().route,
            AppRouteAction::Direct
        );
        assert_eq!(
            resolve_multi_app_state("chrome.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OffAvailable
        );
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::LockedByOther("Profile B".to_string())
        );
        assert_eq!(
            resolve_multi_app_state("telegram.exe", "Profile B", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OnThisProfile
        );
        // Unseen app while app_default_off == true is OffAvailable
        assert_eq!(
            resolve_multi_app_state("newapp.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OffAvailable
        );

        // 4) Toggling TURN OFF ALL (OFF) keeps already-seen apps Direct (OffAvailable),
        // even a newly appeared app ("lateapp.exe") seen during OFF-ALL stays OffAvailable,
        // while a brand-new unseen app ("newapp.exe") resolves OnThisProfile on Profile A
        let listed_after = vec![
            "chrome.exe".to_string(),
            "discord.exe".to_string(),
            "telegram.exe".to_string(),
            "lateapp.exe".to_string(),
        ];
        resume_default_on_for_new_apps(
            "Profile A",
            &listed_after,
            &mut profiles,
            &mut global,
            Some("Profile A"),
            true,
        );
        assert_eq!(
            resolve_multi_app_state("chrome.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OffAvailable
        );
        assert_eq!(
            resolve_multi_app_state("lateapp.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OffAvailable
        );
        assert_eq!(
            resolve_multi_app_state("newapp.exe", "Profile A", &profiles, &global, Some("Profile A"), true),
            MultiAppState::OnThisProfile
        );
    }

    #[test]
    fn unified_routing_policy_migrates_and_updates_targets() {
        use crate::policy::{DefaultRoute, ResolvedAppTarget, RoutingPolicy};

        let mut p1 = Profile::default();
        p1.set_app_policy(
            "discord.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                ..Default::default()
            },
        );
        let mut p2 = Profile::default();
        p2.set_app_policy(
            "telegram.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                ..Default::default()
            },
        );
        let mut map = BTreeMap::new();
        map.insert("Primary".to_string(), p1);
        map.insert("Tokyo".to_string(), p2);

        let mut unified = RoutingPolicy::default();
        migrate_legacy_routing_policy(&map, &BTreeMap::new(), "Primary", &mut unified);

        assert_eq!(
            unified.default_route,
            DefaultRoute::Profile("Primary".to_string())
        );
        assert_eq!(
            unified.effective_target("discord.exe"),
            ResolvedAppTarget::Direct
        );
        assert_eq!(
            unified.effective_target("telegram.exe"),
            ResolvedAppTarget::Profile("Tokyo".to_string())
        );

        // Renaming a profile seamlessly updates default_route and all targeting app rules
        unified.rename_profile("Tokyo", "Japan Reality");
        assert_eq!(
            unified.effective_target("telegram.exe"),
            ResolvedAppTarget::Profile("Japan Reality".to_string())
        );

        // Removing a profile resets its app overrides safely to Default
        unified.remove_profile("Japan Reality");
        assert_eq!(
            unified.effective_target("telegram.exe"),
            ResolvedAppTarget::Default
        );
    }
}

