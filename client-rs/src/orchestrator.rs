use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use crate::adblock::AdblockEngine;
use crate::engine::{self, Engine, EngineEvent};
use crate::per_app::AppTrafficTracker;
use crate::policy::{
    AppPolicy, AppRouteAction, DefaultRoute, RoutingPolicy, is_internal_vpn_process,
    normalize_app_key,
};
use crate::profiles::{Profile, ProtocolMode};
use crate::proxy::{self, RouterBackendEntry, RouterOptions};
use crate::shaper::ShaperRouter;
use crate::store::{RoutingMode, Store};

/// 300 samples at 1 Hz = true 5-minute rolling throughput history.
const SPARK_MAX: usize = 300;

#[derive(Clone, Copy)]
pub struct RouterRuntimeSettings<'a> {
    pub routing_mode: RoutingMode,
    pub local_proxy_port: u16,
    pub allow_lan_proxy: bool,
    pub block_quic_on_cap: bool,
    pub block_quic_on_tcp: bool,
    pub global_rules: &'a BTreeMap<String, AppPolicy>,
    pub routing_policy: &'a RoutingPolicy,
}

impl<'a> RouterRuntimeSettings<'a> {
    pub fn from_settings(settings: &'a crate::store::AppSettings, routing_mode: RoutingMode) -> Self {
        Self {
            routing_mode,
            local_proxy_port: settings.local_proxy_port,
            allow_lan_proxy: settings.allow_lan_proxy,
            block_quic_on_cap: settings.block_quic_on_cap,
            block_quic_on_tcp: settings.block_quic_on_tcp,
            global_rules: &settings.global_app_rules,
            routing_policy: &settings.routing_policy,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnState {
    Disconnected,
    Connecting,
    Authenticating,
    Establishing,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OrchestratorLevel {
    Info,
    Warn,
    Err,
    Ok,
}

pub struct LogMessage {
    pub level: OrchestratorLevel,
    pub text: String,
}

pub struct TunnelSlot {
    pub name: String,
    pub profile: Profile,
    pub engine: Option<Engine>,
    pub xray_sidecar: Option<Engine>,
    pub xray_socks_port: Option<u16>,
    pub conn: ConnState,
    pub connected_at: Option<Instant>,
    pub disconnect_at: Option<Instant>,
    pub assigned_ip: Option<String>,
    pub assigned_netmask: Option<String>,
    pub assigned_dns: Option<String>,
    pub assigned_mtu: Option<String>,
    pub tun_dev: Option<String>,
    pub tun_idx: Option<String>,
    pub oc_bridge_mode: bool,
    pub oc_bridge_ready: bool,
    pub latency_ms: Option<u32>,
    pub session_tx: u64,
    pub session_rx: u64,
    pub last_tx: u64,
    pub last_rx: u64,
    pub last_sample: Option<Instant>,
    pub speed_tx: f64,
    pub speed_rx: f64,
    pub peak_tx: f64,
    pub peak_rx: f64,
    pub last_error: Option<String>,
    pub pending_tx: u64,
    pub pending_rx: u64,
}

impl TunnelSlot {
    fn new(name: String, profile: Profile, oc_bridge_mode: bool) -> Self {
        Self {
            name,
            profile,
            engine: None,
            xray_sidecar: None,
            xray_socks_port: None,
            conn: ConnState::Connecting,
            connected_at: None,
            disconnect_at: None,
            assigned_ip: None,
            assigned_netmask: None,
            assigned_dns: None,
            assigned_mtu: None,
            tun_dev: None,
            tun_idx: None,
            oc_bridge_mode,
            oc_bridge_ready: false,
            latency_ms: None,
            session_tx: 0,
            session_rx: 0,
            last_tx: 0,
            last_rx: 0,
            last_sample: None,
            speed_tx: 0.0,
            speed_rx: 0.0,
            peak_tx: 0.0,
            peak_rx: 0.0,
            last_error: None,
            pending_tx: 0,
            pending_rx: 0,
        }
    }
}

pub struct TunnelOrchestrator {
    pub multi_profile_mode: bool,
    pub primary_profile: Option<String>,
    pub slots: BTreeMap<String, TunnelSlot>,
    pub router_engine: Option<Engine>,
    pub router_mixed_port: Option<u16>,
    pub clash_api_port: Option<u16>,
    pub uses_default_selector: bool,
    pub router_last_tx: u64,
    pub router_last_rx: u64,
    pub router_last_sample: Option<Instant>,
    pub router_speed_tx: f64,
    pub router_speed_rx: f64,
    pub shaper: Option<ShaperRouter>,
    pub adblock: AdblockEngine,

    outbound_to_profile: HashMap<String, String>,
    profile_to_outbound: HashMap<String, String>,
    delay_probe_rx: Option<Receiver<Vec<(String, Option<u32>)>>>,

    pub spark_tx: VecDeque<f32>,
    pub spark_rx: VecDeque<f32>,
    pub peak_tx: f64,
    pub peak_rx: f64,
    pub session_app_traffic: HashMap<String, (u64, u64)>,
    pending_app_traffic: HashMap<(String, String), (u64, u64)>,
    pub app_tracker: AppTrafficTracker,
    last_flush: Instant,

    pub engine_version: String,
    pub singbox_version: Option<String>,
    pub xray_version: Option<String>,
    pub last_error: Option<String>,
    last_router_error: Option<String>,
}

pub struct PumpOutput {
    pub logs: Vec<LogMessage>,
    pub toasts: Vec<String>,
    pub notify_auto_connect_error: Option<String>,
    pub any_transitioned: bool,
    pub delay_results: Vec<(String, Option<u32>)>,
}

impl TunnelOrchestrator {
    pub fn new(multi_profile_mode: bool, blocklists_dir: PathBuf) -> Self {
        Self {
            multi_profile_mode,
            primary_profile: None,
            slots: BTreeMap::new(),
            router_engine: None,
            router_mixed_port: None,
            clash_api_port: None,
            uses_default_selector: false,
            router_last_tx: 0,
            router_last_rx: 0,
            router_last_sample: None,
            router_speed_tx: 0.0,
            router_speed_rx: 0.0,
            shaper: None,
            adblock: AdblockEngine::new(blocklists_dir),
            outbound_to_profile: HashMap::new(),
            profile_to_outbound: HashMap::new(),
            delay_probe_rx: None,
            spark_tx: VecDeque::from(vec![0.0; SPARK_MAX]),
            spark_rx: VecDeque::from(vec![0.0; SPARK_MAX]),
            peak_tx: 0.0,
            peak_rx: 0.0,
            session_app_traffic: HashMap::new(),
            pending_app_traffic: HashMap::new(),
            app_tracker: AppTrafficTracker::new(),
            last_flush: Instant::now(),
            engine_version: "OpenConnect".to_string(),
            singbox_version: engine::detect_singbox_version(),
            xray_version: engine::detect_xray_version(),
            last_error: None,
            last_router_error: None,
        }
    }

    pub fn refresh_core_versions(&mut self) {
        self.singbox_version = engine::detect_singbox_version();
        self.xray_version = engine::detect_xray_version();
    }

    /// Human-readable active engine descriptor for the footer.
    pub fn active_engine_label(&self, selected: &str, selected_proto: ProtocolMode) -> String {
        if let Some(slot) = self.slots.get(selected) {
            if slot.xray_sidecar.is_some() {
                let xv = self.xray_version.as_deref().unwrap_or("core");
                return format!("xray {xv}");
            }
            if slot.profile.protocol == ProtocolMode::OpenConnect {
                return self.engine_version.clone();
            }
            if let Some(ref sb) = self.singbox_version {
                return format!("sing-box {sb}");
            }
            return "sing-box".to_string();
        }
        if selected_proto == ProtocolMode::OpenConnect {
            self.engine_version.clone()
        } else if selected_proto == ProtocolMode::XrayRaw {
            format!("xray {}", self.xray_version.as_deref().unwrap_or("not installed"))
        } else if let Some(ref sb) = self.singbox_version {
            format!("sing-box {sb}")
        } else {
            self.engine_version.clone()
        }
    }

    pub fn active_count(&self) -> usize {
        self.slots
            .values()
            .filter(|s| {
                !matches!(s.conn, ConnState::Disconnected | ConnState::Error)
            })
            .count()
    }

    pub fn connected_count(&self) -> usize {
        self.slots
            .values()
            .filter(|s| s.conn == ConnState::Connected)
            .count()
    }

    pub fn aggregate_conn_state(&self, selected: &str) -> ConnState {
        if let Some(s) = self.slots.get(selected) {
            return s.conn;
        }
        if self.slots.values().any(|s| s.conn == ConnState::Connected) {
            return ConnState::Connected;
        }
        if self
            .slots
            .values()
            .any(|s| matches!(s.conn, ConnState::Connecting | ConnState::Authenticating | ConnState::Establishing))
        {
            return ConnState::Connecting;
        }
        if self.slots.values().any(|s| s.conn == ConnState::Disconnecting) {
            return ConnState::Disconnecting;
        }
        if self.slots.values().any(|s| s.conn == ConnState::Error) {
            return ConnState::Error;
        }
        ConnState::Disconnected
    }

    pub fn total_speeds(&self) -> (f64, f64) {
        let oc_tx: f64 = self
            .slots
            .values()
            .filter(|s| s.engine.is_some() && !s.oc_bridge_mode)
            .map(|s| s.speed_tx)
            .sum();
        let oc_rx: f64 = self
            .slots
            .values()
            .filter(|s| s.engine.is_some() && !s.oc_bridge_mode)
            .map(|s| s.speed_rx)
            .sum();
        (oc_tx + self.router_speed_tx, oc_rx + self.router_speed_rx)
    }

    pub fn total_session_bytes(&self) -> (u64, u64) {
        let tx = self.slots.values().map(|s| s.session_tx).sum::<u64>();
        let rx = self.slots.values().map(|s| s.session_rx).sum::<u64>();
        (tx, rx)
    }

    pub fn slot_conn(&self, name: &str) -> ConnState {
        self.slots
            .get(name)
            .map(|s| s.conn)
            .unwrap_or(ConnState::Disconnected)
    }

    pub fn has_connected_or_working(&self) -> bool {
        self.active_count() > 0 || self.router_engine.is_some()
    }

    pub fn set_preferred_primary(&mut self, name: Option<String>) {
        self.primary_profile = name.filter(|n| !n.trim().is_empty());
    }

    pub fn effective_primary(&self) -> Option<String> {
        if let Some(ref p) = self.primary_profile {
            if let Some(s) = self.slots.get(p) {
                if !matches!(
                    s.conn,
                    ConnState::Disconnected | ConnState::Error | ConnState::Disconnecting
                ) {
                    return Some(p.clone());
                }
            }
        }
        if let Some(s) = self.slots.values().find(|s| s.conn == ConnState::Connected) {
            return Some(s.name.clone());
        }
        self.slots
            .values()
            .find(|s| {
                !matches!(
                    s.conn,
                    ConnState::Disconnected | ConnState::Error | ConnState::Disconnecting
                )
            })
            .map(|s| s.name.clone())
    }

    /// Hot-switch the Multi-Mode Default Route using Clash API (`PUT /proxies/default-select`)
    /// with ZERO `sing-box` restart when possible, falling back to clean rebuild otherwise.
    pub fn apply_default_route_live(
        &mut self,
        target: &DefaultRoute,
        rt: RouterRuntimeSettings<'_>,
    ) -> Result<(bool, Vec<LogMessage>), String> {
        let mut logs = Vec::new();
        match target {
            DefaultRoute::Profile(name) => {
                self.primary_profile = Some(name.clone());
            }
            DefaultRoute::ActivePrimary => {}
            DefaultRoute::Direct => {}
        }

        if self.router_engine.is_none() {
            return Ok((false, logs));
        }

        // Fast zero-drop path: Clash API `default-select` hot switch!
        if self.uses_default_selector {
            if let Some(port) = self.clash_api_port {
                let desired_tag = match target {
                    DefaultRoute::Direct => Some("direct".to_string()),
                    DefaultRoute::Profile(name) => self.profile_to_outbound.get(name).cloned(),
                    DefaultRoute::ActivePrimary => self
                        .effective_primary()
                        .and_then(|ep| self.profile_to_outbound.get(&ep).cloned()),
                };
                if let Some(tag) = desired_tag {
                    if engine::clash_select_proxy(port, "default-select", &tag).is_ok() {
                        logs.push(LogMessage {
                            level: OrchestratorLevel::Ok,
                            text: format!(
                                "hot-switched default route to '{}' (zero drop).",
                                target.label(self.effective_primary().as_deref())
                            ),
                        });
                        return Ok((true, logs));
                    }
                }
            }
        }

        // Fallback: rebuild router cleanly if topology changed (e.g. speed cap active on primary).
        let eff = match target {
            DefaultRoute::Profile(n) if self.slots.contains_key(n) => n.clone(),
            _ => self.effective_primary().unwrap_or_default(),
        };
        if !eff.is_empty() {
            self.rebuild_master_router(&eff, rt, &mut logs)?;
        }
        Ok((false, logs))
    }

    #[allow(dead_code)]
    pub fn set_primary_profile(
        &mut self,
        name: &str,
        rt: RouterRuntimeSettings<'_>,
    ) -> Result<Vec<LogMessage>, String> {
        let (_, logs) =
            self.apply_default_route_live(&DefaultRoute::Profile(name.to_string()), rt)?;
        Ok(logs)
    }

    #[allow(dead_code)]
    pub fn assigned_apps_for_slot(
        &self,
        slot_name: &str,
        profiles: &BTreeMap<String, Profile>,
        global_rules: &BTreeMap<String, AppPolicy>,
    ) -> Vec<String> {
        let eff_primary = self.effective_primary();
        let primary_name = eff_primary.as_deref();
        let primary_prof = primary_name.and_then(|pn| {
            self.slots
                .get(pn)
                .map(|s| &s.profile)
                .or_else(|| profiles.get(pn))
        });
        let is_secondary = primary_name.map(|pn| pn != slot_name).unwrap_or(false);
        let slot_prof = self
            .slots
            .get(slot_name)
            .map(|s| &s.profile)
            .or_else(|| profiles.get(slot_name));

        let mut all_exes = BTreeSet::new();
        for k in global_rules.keys() {
            let nk = normalize_app_key(k);
            if !is_internal_vpn_process(&nk) {
                all_exes.insert(nk);
            }
        }
        for p in profiles.values() {
            for k in p.app_rules.keys() {
                let nk = normalize_app_key(k);
                if !is_internal_vpn_process(&nk) {
                    all_exes.insert(nk);
                }
            }
        }
        for s in self.slots.values() {
            for k in s.profile.app_rules.keys() {
                let nk = normalize_app_key(k);
                if !is_internal_vpn_process(&nk) {
                    all_exes.insert(nk);
                }
            }
        }

        let mut assigned = BTreeSet::new();
        for exe in all_exes {
            if let Some(pp) = primary_prof {
                if let Some(pol) = pp.get_app_policy(&exe).filter(|p| !p.is_noop()) {
                    if !matches!(pol.route, AppRouteAction::Direct | AppRouteAction::Block)
                        && pol.target_profile.as_deref() == Some(slot_name)
                    {
                        assigned.insert(exe);
                    }
                    continue;
                }
            }

            if let Some(sp) = slot_prof {
                if let Some(pol) = sp.get_app_policy(&exe).filter(|p| !p.is_noop()) {
                    if !matches!(pol.route, AppRouteAction::Direct | AppRouteAction::Block) {
                        if let Some(tp) = pol.target_profile.as_deref().filter(|t| !t.is_empty()) {
                            if tp == slot_name {
                                assigned.insert(exe);
                            }
                        } else if is_secondary {
                            assigned.insert(exe);
                        }
                    }
                    continue;
                }
            }

            let g_pol = global_rules.get(&exe).or_else(|| {
                global_rules
                    .iter()
                    .find(|(k, _)| normalize_app_key(k) == exe)
                    .map(|(_, v)| v)
            });
            if let Some(pol) = g_pol.filter(|p| !p.is_noop()) {
                if !matches!(pol.route, AppRouteAction::Direct | AppRouteAction::Block)
                    && pol.target_profile.as_deref() == Some(slot_name)
                {
                    assigned.insert(exe);
                }
            }
        }

        assigned.into_iter().collect()
    }

    #[allow(dead_code)]
    pub fn has_router_bridge(&self, name: &str) -> bool {
        self.router_engine.is_some()
            && self
                .slots
                .get(name)
                .map(|s| {
                    !matches!(s.conn, ConnState::Disconnected | ConnState::Error)
                        && (s.engine.is_none() || s.oc_bridge_mode)
                })
                .unwrap_or(false)
    }

    fn ensure_shaper(&mut self) -> Result<u16, String> {
        if let Some(ref s) = self.shaper {
            return Ok(s.port());
        }
        let s = ShaperRouter::start(self.adblock.clone())?;
        let port = s.port();
        self.shaper = Some(s);
        Ok(port)
    }

    pub fn connect_profile(
        &mut self,
        name: &str,
        profile: Profile,
        rt: RouterRuntimeSettings<'_>,
        oc_engine_path: &Option<(PathBuf, PathBuf)>,
        is_admin: bool,
        store: &Store,
    ) -> Result<Vec<LogMessage>, String> {
        let mut logs = Vec::new();
        if !self.multi_profile_mode {
            // Single-profile mode cleanly tears down any existing slot (including a still-exiting
            // OpenConnect process) before starting the new tunnel so the exclusive TUN adapter is free.
            self.force_kill_all(store);
        } else if profile.protocol == ProtocolMode::OpenConnect {
            // Only one native OpenConnect Wintun driver adapter can run at once.
            if let Some(other) = self.slots.values().find(|s| {
                s.profile.protocol == ProtocolMode::OpenConnect
                    && s.name != name
                    && s.conn != ConnState::Error
                    && s.conn != ConnState::Disconnected
            }) {
                return Err(format!(
                    "OpenConnect adapter is already in use by '{}'. You can combine OpenConnect with WireGuard, V2Ray/Xray, or Proxy profiles simultaneously.",
                    other.name
                ));
            }
        }

        if is_admin
            && self.slots.is_empty()
            && self.router_engine.is_none()
            && engine::cleanup_stale_engines()
        {
            logs.push(LogMessage {
                level: OrchestratorLevel::Warn,
                text: "cleaned up stale background VPN process before connecting.".to_string(),
            });
        }

        self.last_error = None;
        if self.slots.is_empty() {
            self.session_app_traffic.clear();
            self.peak_tx = 0.0;
            self.peak_rx = 0.0;
            self.spark_tx = VecDeque::from(vec![0.0; SPARK_MAX]);
            self.spark_rx = VecDeque::from(vec![0.0; SPARK_MAX]);
        }

        let had_active_primary = self.effective_primary().is_some();

        // Xray-core sidecar path (XHTTP, XrayRaw, or explicit XrayCore preference)
        if profile.needs_xray_sidecar() {
            let Some(xray_exe) = engine::find_xray() else {
                return Err(
                    "xray-core engine not found (required for XHTTP / Xray Raw / Xray Core mode). Install it in Settings -> Cores & Data."
                        .to_string(),
                );
            };
            if engine::find_singbox().is_none() {
                return Err(
                    "sing-box router engine not found (required to bridge xray-core into TUN/System proxy)."
                        .to_string(),
                );
            }
            let xray_port = proxy::allocate_loopback_port()?;
            let cfg_path = crate::store::data_dir().join(format!("xray_{xray_port}.json"));
            crate::v2ray::build_xray_sidecar_config(&profile, xray_port, &cfg_path)?;

            let xray_eng = Engine::spawn_xray(&xray_exe, &cfg_path)?;
            let mut slot = TunnelSlot::new(name.to_string(), profile.clone(), false);
            slot.xray_sidecar = Some(xray_eng);
            slot.xray_socks_port = Some(xray_port);
            slot.conn = ConnState::Establishing;
            self.slots.insert(name.to_string(), slot);
            if !had_active_primary {
                self.primary_profile = Some(name.to_string());
            }
            logs.push(LogMessage {
                level: OrchestratorLevel::Info,
                text: format!(
                    "launching xray-core sidecar on 127.0.0.1:{xray_port} for {name} ({})",
                    profile.protocol.label()
                ),
            });
            if let Err(e) = self.rebuild_master_router(name, rt, &mut logs) {
                if let Some(mut failed) = self.slots.remove(name) {
                    if let Some(mut xray) = failed.xray_sidecar.take() {
                        xray.kill();
                    }
                }
                if self.router_engine.is_none() {
                    proxy::set_system_proxy(false, "");
                }
                return Err(e);
            }
            return Ok(logs);
        }

        match profile.protocol {
            ProtocolMode::OpenConnect => {
                let Some((exe, bin)) = oc_engine_path.clone() else {
                    return Err("Engine missing: openconnect_core not found.".to_string());
                };
                let use_bridge = engine::find_singbox().is_some();

                let mode_str = if use_bridge || rt.routing_mode == RoutingMode::Tun {
                    "tun"
                } else {
                    "system"
                };

                let script = bin.join(crate::platform::vpnc_script_name());
                let (args, stdin_password) = {
                    #[cfg(windows)]
                    {
                        let mut a = vec![
                            "--server".to_string(),
                            profile.server.clone(),
                            "--user".to_string(),
                            profile.user.clone(),
                            "--password".to_string(),
                            profile.password.clone(),
                            "--mode".to_string(),
                            mode_str.to_string(),
                        ];
                        if script.exists() {
                            a.push("--vpnc-script".to_string());
                            a.push(script.display().to_string());
                        }
                        a.push(if profile.no_dtls {
                            "--no-dtls".to_string()
                        } else {
                            "--allow-dtls".to_string()
                        });
                        if profile.no_cert_check {
                            a.push("--no-cert-check".to_string());
                        }
                        (a, None::<String>)
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = mode_str;
                        // Upstream Unix `openconnect` CLI flags (avoids exposing password in `ps`).
                        let mut a = vec!["--non-inter".to_string(), "--passwd-on-stdin".to_string()];
                        if !profile.user.trim().is_empty() {
                            a.push(format!("--user={}", profile.user.trim()));
                        }
                        if script.exists() {
                            a.push(format!("--script={}", script.display()));
                        }
                        if profile.no_dtls {
                            a.push("--no-dtls".to_string());
                        }
                        let host_arg = if profile.port > 0
                            && profile.port != 443
                            && !profile.server.contains(':')
                        {
                            format!("{}:{}", profile.server.trim(), profile.port)
                        } else {
                            profile.server.trim().to_string()
                        };
                        a.push(host_arg);
                        (a, Some(profile.password.clone()))
                    }
                };

                let mut envs: Vec<(String, String)> = Vec::new();
                if use_bridge {
                    envs.push(("OC_BRIDGE_ONLY".into(), "1".into()));
                }
                if profile.has_custom_dns_override() && !use_bridge {
                    let ips = profile.dns.static_servers();
                    if !ips.is_empty() {
                        envs.push(("OC_DNS_OVERRIDE".into(), ips.join(" ")));
                    }
                }
                if profile.split_tunnel.bypass_lan {
                    envs.push(("OC_BYPASS_LAN".into(), "1".into()));
                }
                if !profile.split_tunnel.cidrs.is_empty() && !use_bridge {
                    envs.push(("OC_BYPASS_CIDRS".into(), profile.split_tunnel.cidrs.join(",")));
                }
                let env_refs: Vec<(&str, &str)> =
                    envs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

                let mut eng = Engine::spawn(&exe, &bin, args, &env_refs)?;
                if let Some(pw) = stdin_password {
                    eng.send_line(&pw);
                }
                let mut slot = TunnelSlot::new(name.to_string(), profile.clone(), use_bridge);
                slot.engine = Some(eng);
                self.slots.insert(name.to_string(), slot);
                if !had_active_primary {
                    self.primary_profile = Some(name.to_string());
                }

                logs.push(LogMessage {
                    level: OrchestratorLevel::Info,
                    text: format!(
                        "launching OpenConnect for {}{}",
                        profile.server,
                        if use_bridge { " (router bridge)" } else { "" }
                    ),
                });
            }
            ProtocolMode::WireGuard
            | ProtocolMode::Vless
            | ProtocolMode::Vmess
            | ProtocolMode::Trojan
            | ProtocolMode::Hysteria2
            | ProtocolMode::Tuic
            | ProtocolMode::XrayRaw => {
                if engine::find_singbox().is_none() {
                    return Err(format!(
                        "sing-box engine not found for {} tunnel",
                        profile.protocol.label()
                    ));
                }
                let mut slot = TunnelSlot::new(name.to_string(), profile.clone(), false);
                slot.conn = ConnState::Establishing;
                self.slots.insert(name.to_string(), slot);
                if !had_active_primary {
                    self.primary_profile = Some(name.to_string());
                }
                if let Err(e) = self.rebuild_master_router(name, rt, &mut logs) {
                    self.slots.remove(name);
                    if self.router_engine.is_none() {
                        proxy::set_system_proxy(false, "");
                    }
                    return Err(e);
                }
            }
            ProtocolMode::Shadowsocks
            | ProtocolMode::Socks5
            | ProtocolMode::Socks4
            | ProtocolMode::Http => {
                if engine::find_singbox().is_some() {
                    let mut slot = TunnelSlot::new(name.to_string(), profile.clone(), false);
                    slot.conn = ConnState::Establishing;
                    self.slots.insert(name.to_string(), slot);
                    if !had_active_primary {
                        self.primary_profile = Some(name.to_string());
                    }
                    if let Err(e) = self.rebuild_master_router(name, rt, &mut logs) {
                        self.slots.remove(name);
                        if self.router_engine.is_none() {
                            proxy::set_system_proxy(false, "");
                        }
                        return Err(e);
                    }
                } else {
                    let eng = proxy::spawn_proxy_relay(profile.clone(), rt.routing_mode)?;
                    let mut slot = TunnelSlot::new(name.to_string(), profile.clone(), false);
                    slot.engine = Some(eng);
                    self.slots.insert(name.to_string(), slot);
                    if !had_active_primary {
                        self.primary_profile = Some(name.to_string());
                    }
                }
            }
        }

        Ok(logs)
    }

    pub fn disconnect_profile(
        &mut self,
        name: &str,
        store: &Store,
        rt: RouterRuntimeSettings<'_>,
    ) -> Vec<LogMessage> {
        let mut logs = Vec::new();
        self.flush_usage(store);

        let was_router_slot = self
            .slots
            .get(name)
            .map(|s| s.engine.is_none() || s.oc_bridge_mode)
            .unwrap_or(false);

        if let Some(mut slot) = self.slots.remove(name) {
            if let Some(mut xray) = slot.xray_sidecar.take() {
                xray.kill();
            }
            if let Some(ref mut eng) = slot.engine {
                if eng.supports_graceful_quit() {
                    eng.request_graceful_stop();
                    slot.conn = ConnState::Disconnecting;
                    slot.speed_tx = 0.0;
                    slot.speed_rx = 0.0;
                    slot.disconnect_at = Some(Instant::now() + Duration::from_millis(850));
                    self.slots.insert(name.to_string(), slot);
                } else {
                    eng.kill();
                }
            }
            logs.push(LogMessage {
                level: OrchestratorLevel::Info,
                text: format!("disconnected profile '{name}'."),
            });
        }

        if was_router_slot {
            let remaining_primary = self.effective_primary().unwrap_or_default();
            if self.slots.values().any(|s| {
                s.conn != ConnState::Error
                    && s.conn != ConnState::Disconnected
                    && s.conn != ConnState::Disconnecting
                    && (s.engine.is_none() || (s.oc_bridge_mode && s.oc_bridge_ready))
            }) {
                let _ = self.rebuild_master_router(&remaining_primary, rt, &mut logs);
            } else {
                self.stop_master_router();
                proxy::set_system_proxy(false, "");
            }
        }
        if self.router_engine.is_none()
            && !self.slots.values().any(|s| {
                !matches!(
                    s.conn,
                    ConnState::Disconnected | ConnState::Disconnecting | ConnState::Error
                )
            })
        {
            proxy::set_system_proxy(false, "");
        }
        logs
    }

    pub fn disconnect_all(&mut self, store: &Store) -> Vec<LogMessage> {
        let mut logs = Vec::new();
        proxy::set_system_proxy(false, "");
        self.flush_usage(store);
        self.stop_master_router();
        if let Some(s) = self.shaper.take() {
            s.shutdown();
        }

        let keys: Vec<String> = self.slots.keys().cloned().collect();
        for k in keys {
            if let Some(mut slot) = self.slots.remove(&k) {
                if let Some(mut xray) = slot.xray_sidecar.take() {
                    xray.kill();
                }
                if let Some(mut eng) = slot.engine.take() {
                    if eng.supports_graceful_quit() {
                        eng.request_graceful_stop();
                        slot.engine = Some(eng);
                        slot.conn = ConnState::Disconnecting;
                        slot.speed_tx = 0.0;
                        slot.speed_rx = 0.0;
                        slot.disconnect_at = Some(Instant::now() + Duration::from_millis(850));
                        self.slots.insert(k, slot);
                    } else {
                        eng.kill();
                    }
                }
            }
        }
        if self.slots.is_empty() {
            logs.push(LogMessage {
                level: OrchestratorLevel::Info,
                text: "all tunnels disconnected.".to_string(),
            });
        }
        logs
    }

    pub fn force_kill_all(&mut self, store: &Store) {
        self.flush_usage(store);
        proxy::set_system_proxy(false, "");
        self.stop_master_router();
        if let Some(s) = self.shaper.take() {
            s.shutdown();
        }
        for slot in self.slots.values_mut() {
            if let Some(mut xray) = slot.xray_sidecar.take() {
                xray.kill();
            }
            if let Some(mut eng) = slot.engine.take() {
                eng.kill();
            }
        }
        self.slots.clear();
    }

    /// Hot-apply speed limit changes from Session Controls or Configure modal without dropping TCP!
    pub fn hot_update_bandwidth(
        &mut self,
        profile_name: &str,
        new_profile: &Profile,
        rt: RouterRuntimeSettings<'_>,
    ) -> Vec<LogMessage> {
        let mut logs = Vec::new();
        let was_active_bw = self
            .slots
            .get(profile_name)
            .map(|s| s.profile.default_bandwidth.is_active())
            .unwrap_or(false);
        if let Some(slot) = self.slots.get_mut(profile_name) {
            slot.profile.default_bandwidth = new_profile.default_bandwidth.clone();
        } else {
            return logs;
        }

        let now_active_bw = new_profile.default_bandwidth.is_active();
        if self.router_engine.is_some() && was_active_bw == now_active_bw {
            // Update live token bucket in-place with zero router restart.
            if let Some(idx) = self.router_entry_index(profile_name) {
                if let Some(ref shaper) = self.shaper {
                    shaper.update_bandwidth(&format!("prof:{idx}"), &new_profile.default_bandwidth);
                }
                logs.push(LogMessage {
                    level: OrchestratorLevel::Info,
                    text: format!("live speed cap updated for '{profile_name}'."),
                });
                return logs;
            }
        }
        // Otherwise topology changed (e.g. direct -> capped shaper outbound); reload cleanly.
        let _ = self.apply_profile_changes(profile_name, new_profile, rt, &mut logs);
        logs
    }

    /// Apply modified profile/global rules cleanly while running (rebuilding sing-box if needed).
    pub fn apply_profile_changes(
        &mut self,
        primary_name: &str,
        updated_profile: &Profile,
        rt: RouterRuntimeSettings<'_>,
        logs: &mut Vec<LogMessage>,
    ) -> Result<(), String> {
        if let Some(slot) = self.slots.get_mut(primary_name) {
            slot.profile = updated_profile.clone();
        }
        if self.slots.is_empty() {
            return Ok(());
        }
        let has_router_eligible = self
            .slots
            .values()
            .any(|s| s.engine.is_none() || (s.oc_bridge_mode && s.oc_bridge_ready));
        if has_router_eligible || self.router_engine.is_some() {
            self.rebuild_master_router(primary_name, rt, logs)?;
            logs.push(LogMessage {
                level: OrchestratorLevel::Ok,
                text: "applied live routing, DNS & rule changes.".to_string(),
            });
        }
        Ok(())
    }

    fn router_entry_index(&self, name: &str) -> Option<usize> {
        let names: Vec<String> = self
            .slots
            .values()
            .filter(|s| {
                s.conn != ConnState::Error
                    && s.conn != ConnState::Disconnected
                    && s.conn != ConnState::Disconnecting
                    && (s.engine.is_none() || (s.oc_bridge_mode && s.oc_bridge_ready))
            })
            .map(|s| s.name.clone())
            .collect();
        names.iter().position(|n| n == name)
    }

    /// Spawn a background Clash API HTTP-204 end-to-end delay probe for every active sing-box slot.
    pub fn trigger_clash_delay_probe(&mut self) {
        let Some(port) = self.clash_api_port else {
            return;
        };
        if self.profile_to_outbound.is_empty() {
            return;
        }
        let targets: Vec<(String, String)> = self
            .profile_to_outbound
            .iter()
            .map(|(p, t)| (p.clone(), t.clone()))
            .collect();
        let (tx, rx) = std::sync::mpsc::channel();
        self.delay_probe_rx = Some(rx);
        std::thread::spawn(move || {
            let mut results = Vec::with_capacity(targets.len());
            for (prof, tag) in targets {
                let ms = engine::clash_test_delay(port, &tag, 4500);
                results.push((prof, ms));
            }
            let _ = tx.send(results);
        });
    }

    fn rebuild_master_router(
        &mut self,
        primary_name: &str,
        rt: RouterRuntimeSettings<'_>,
        logs: &mut Vec<LogMessage>,
    ) -> Result<(), String> {
        let Some(singbox_exe) = engine::find_singbox() else {
            return Err("sing-box engine not found.".to_string());
        };
        let entries: Vec<RouterBackendEntry> = self
            .slots
            .values()
            .filter(|s| {
                s.conn != ConnState::Error
                    && s.conn != ConnState::Disconnected
                    && s.conn != ConnState::Disconnecting
                    && (s.engine.is_none() || (s.oc_bridge_mode && s.oc_bridge_ready))
            })
            .map(|s| RouterBackendEntry {
                name: s.name.clone(),
                profile: s.profile.clone(),
                oc_dev: s.tun_dev.clone(),
                oc_iface: s.tun_idx.clone(),
                oc_bind_ip: s
                    .assigned_ip
                    .as_deref()
                    .and_then(|ip| ip.parse::<IpAddr>().ok()),
                xray_socks_port: s.xray_socks_port,
            })
            .collect();

        if entries.is_empty() {
            self.stop_master_router();
            return Ok(());
        }

        let effective_primary = match &rt.routing_policy.default_route {
            DefaultRoute::Profile(name) if self.multi_profile_mode && entries.iter().any(|e| &e.name == name) => {
                name.clone()
            }
            _ => self
                .effective_primary()
                .filter(|ep| entries.iter().any(|e| &e.name == ep))
                .unwrap_or_else(|| primary_name.to_string()),
        };

        let shaper_port = self.ensure_shaper()?;
        let data_dir = crate::store::data_dir();
        let plan = proxy::build_master_singbox_config_ex(
            &entries,
            &effective_primary,
            rt.routing_mode,
            shaper_port,
            rt.global_rules,
            &self.adblock,
            &data_dir,
            RouterOptions {
                local_proxy_port: rt.local_proxy_port,
                allow_lan_proxy: rt.allow_lan_proxy,
                block_quic_on_cap: rt.block_quic_on_cap,
                block_quic_on_tcp: rt.block_quic_on_tcp,
                multi_mode: self.multi_profile_mode,
                routing_policy: Some(rt.routing_policy),
            },
        )?;

        if let Some(ref shaper) = self.shaper {
            shaper.set_rules(plan.shaper_rules);
        }

        self.stop_master_router();
        self.last_router_error = None;
        let eng = Engine::spawn_singbox(&singbox_exe, &plan.config_path, plan.clash_api_port)?;
        self.router_engine = Some(eng);
        self.router_mixed_port = Some(plan.mixed_port);
        self.clash_api_port = Some(plan.clash_api_port);
        self.uses_default_selector = plan.uses_default_selector;
        self.outbound_to_profile = plan.outbound_to_profile;
        self.profile_to_outbound = plan.profile_to_outbound;
        self.router_last_tx = 0;
        self.router_last_rx = 0;
        self.router_last_sample = None;

        // Apply clean Windows system proxy (`127.0.0.1:PORT` + local-only ProxyOverride) in System & Both modes
        if rt.routing_mode == RoutingMode::Tun {
            proxy::set_system_proxy(false, "");
        } else {
            proxy::set_system_proxy(true, &format!("127.0.0.1:{}", plan.mixed_port));
        }

        logs.push(LogMessage {
            level: OrchestratorLevel::Info,
            text: format!(
                "sing-box router active across {} profile(s) ({} mode, proxy 127.0.0.1:{}).",
                entries.len(),
                rt.routing_mode.label(),
                plan.mixed_port
            ),
        });
        Ok(())
    }

    fn stop_master_router(&mut self) {
        if let Some(mut r) = self.router_engine.take() {
            r.kill();
        }
        self.router_mixed_port = None;
        self.clash_api_port = None;
        self.uses_default_selector = false;
        self.delay_probe_rx = None;
        self.router_speed_tx = 0.0;
        self.router_speed_rx = 0.0;
        self.router_last_sample = None;
        self.outbound_to_profile.clear();
        self.profile_to_outbound.clear();
    }

    pub fn flush_usage(&mut self, store: &Store) {
        for slot in self.slots.values_mut() {
            if slot.pending_tx > 0 || slot.pending_rx > 0 {
                store.add_profile_today(&slot.name, slot.pending_tx, slot.pending_rx);
                slot.pending_tx = 0;
                slot.pending_rx = 0;
            }
        }
        for ((prof, exe), (tx, rx)) in self.pending_app_traffic.drain() {
            store.add_profile_app_today(&prof, &exe, tx, rx);
            if !self.slots.contains_key(&prof) {
                store.add_profile_today(&prof, tx, rx);
            }
        }
        self.last_flush = Instant::now();
    }

    pub fn pump(
        &mut self,
        selected: &str,
        rt: RouterRuntimeSettings<'_>,
        store: &Store,
        auto_connect_pending: &mut bool,
    ) -> PumpOutput {
        let mut out = PumpOutput {
            logs: Vec::new(),
            toasts: Vec::new(),
            notify_auto_connect_error: None,
            any_transitioned: false,
            delay_results: Vec::new(),
        };

        // 0. Drain background Clash API delay probes if ready
        if let Some(ref rx) = self.delay_probe_rx {
            if let Ok(results) = rx.try_recv() {
                for (prof, ms) in &results {
                    if let Some(slot) = self.slots.get_mut(prof) {
                        slot.latency_ms = *ms;
                    }
                }
                out.delay_results = results;
                self.delay_probe_rx = None;
            }
        }

        // 1. Drain per-slot engine events (OpenConnect, standalone relay, and xray sidecar)
        let slot_names: Vec<String> = self.slots.keys().cloned().collect();
        let mut bridge_became_ready: Vec<String> = Vec::new();
        let mut exited_slots: Vec<(String, i32)> = Vec::new();
        let mut exited_xrays: Vec<(String, i32)> = Vec::new();

        for name in slot_names {
            let mut events = Vec::new();
            let mut xray_events = Vec::new();
            let (exited, xray_exited) = if let Some(slot) = self.slots.get_mut(&name) {
                if let Some(ref eng) = slot.engine {
                    while let Ok(ev) = eng.rx.try_recv() {
                        events.push(ev);
                    }
                }
                if let Some(ref xeng) = slot.xray_sidecar {
                    while let Ok(ev) = xeng.rx.try_recv() {
                        xray_events.push(ev);
                    }
                }
                let ex = if let Some(ref mut eng) = slot.engine {
                    eng.try_exit()
                } else {
                    None
                };
                let xex = if let Some(ref mut xeng) = slot.xray_sidecar {
                    let res = xeng.try_exit();
                    if res.is_some() {
                        xray_events.extend(xeng.drain_remaining(Duration::from_millis(120)));
                    }
                    res
                } else {
                    None
                };
                (ex, xex)
            } else {
                (None, None)
            };

            for ev in xray_events {
                if let EngineEvent::Log(line) = ev {
                    let lvl = classify_line(&line);
                    if lvl == OrchestratorLevel::Err {
                        self.last_error = Some(line.clone());
                        if let Some(slot) = self.slots.get_mut(&name) {
                            slot.last_error = Some(line.clone());
                        }
                    }
                    out.logs.push(LogMessage {
                        level: lvl,
                        text: line,
                    });
                }
            }
            if let Some(code) = xray_exited {
                exited_xrays.push((name.clone(), code));
            }

            for ev in events {
                match ev {
                    EngineEvent::Status(s) => {
                        out.any_transitioned = true;
                        let mut trigger_ac_fail: Option<String> = None;
                        if let Some(slot) = self.slots.get_mut(&name) {
                            match s.as_str() {
                                "CONNECTING" => {
                                    slot.conn = ConnState::Connecting;
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Info,
                                        text: format!("[{name}] connecting…"),
                                    });
                                }
                                "AUTHENTICATING" => {
                                    slot.conn = ConnState::Authenticating;
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Info,
                                        text: format!("[{name}] authenticating…"),
                                    });
                                }
                                "ESTABLISHING" => {
                                    slot.conn = ConnState::Establishing;
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Info,
                                        text: format!("[{name}] setting up virtual adapter…"),
                                    });
                                }
                                "CONNECTED" => {
                                    slot.conn = ConnState::Connected;
                                    slot.connected_at = Some(Instant::now());
                                    slot.last_error = None;
                                    *auto_connect_pending = false;
                                    if slot.oc_bridge_mode {
                                        slot.oc_bridge_ready = true;
                                        bridge_became_ready.push(name.clone());
                                    }
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Ok,
                                        text: format!("[{name}] tunnel established and connected."),
                                    });
                                }
                                "DISCONNECTED" => {
                                    slot.conn = ConnState::Disconnected;
                                    slot.connected_at = None;
                                    slot.speed_tx = 0.0;
                                    slot.speed_rx = 0.0;
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Info,
                                        text: format!("[{name}] disconnected."),
                                    });
                                }
                                "ERROR" => {
                                    slot.conn = ConnState::Error;
                                    slot.connected_at = None;
                                    slot.speed_tx = 0.0;
                                    slot.speed_rx = 0.0;
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Err,
                                        text: format!("[{name}] connection failed."),
                                    });
                                    if *auto_connect_pending {
                                        trigger_ac_fail = Some(
                                            slot.last_error
                                                .clone()
                                                .unwrap_or_else(|| "Connection failed.".to_string()),
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                        if let Some(detail) = trigger_ac_fail {
                            *auto_connect_pending = false;
                            out.notify_auto_connect_error = Some(detail);
                        }
                    }
                    EngineEvent::Info(k, v) => {
                        if let Some(slot) = self.slots.get_mut(&name) {
                            match k.as_str() {
                                "IP" => {
                                    slot.assigned_ip = Some(v.clone());
                                    out.logs.push(LogMessage {
                                        level: OrchestratorLevel::Info,
                                        text: format!("[{name}] assigned address {v}"),
                                    });
                                }
                                "NETMASK" => slot.assigned_netmask = Some(v.clone()),
                                "DNS" => slot.assigned_dns = Some(v.clone()),
                                "MTU" => slot.assigned_mtu = Some(v.clone()),
                                "TUNDEV" => slot.tun_dev = Some(v.clone()),
                                "TUNIDX" => slot.tun_idx = Some(v.clone()),
                                _ => {}
                            }
                        }
                    }
                    EngineEvent::Stats { tx, rx } => {
                        self.record_slot_stats(&name, tx, rx);
                    }
                    EngineEvent::RouterStats {
                        tx,
                        rx,
                        per_outbound,
                        per_app_outbound,
                    } => {
                        self.record_router_stats(selected, tx, rx, per_outbound, per_app_outbound);
                    }
                    EngineEvent::AdblockHit { domain, reason } => {
                        let primary_lbl = self
                            .effective_primary()
                            .unwrap_or_else(|| selected.to_string());
                        self.adblock
                            .record_blocked(&domain, &primary_lbl, None, &reason);
                    }
                    EngineEvent::Log(line) => {
                        if let Some(idx) = line.find("Loaded OpenConnect engine ") {
                            let ver = line[idx + 26..].trim();
                            if !ver.is_empty() {
                                self.engine_version = ver.to_string();
                            }
                        }
                        let lvl = classify_line(&line);
                        if lvl == OrchestratorLevel::Err {
                            let cleaned = line.trim_start_matches("LOG:").trim().to_string();
                            self.last_error = Some(cleaned.clone());
                            if let Some(slot) = self.slots.get_mut(&name) {
                                slot.last_error = Some(cleaned);
                            }
                        }
                        out.logs.push(LogMessage {
                            level: lvl,
                            text: line,
                        });
                    }
                }
            }

            if let Some(code) = exited {
                exited_slots.push((name, code));
            }
        }

        for bname in bridge_became_ready {
            if let Err(e) = self.rebuild_master_router(&bname, rt, &mut out.logs) {
                out.logs.push(LogMessage {
                    level: OrchestratorLevel::Err,
                    text: format!("bridge router start failed: {e}"),
                });
                out.toasts.push(e);
            }
        }

        let mut router_backend_lost = false;
        for (name, code) in exited_xrays {
            out.any_transitioned = true;
            router_backend_lost = true;
            if let Some(slot) = self.slots.get_mut(&name) {
                slot.xray_sidecar = None;
                slot.xray_socks_port = None;
                slot.conn = ConnState::Error;
                slot.connected_at = None;
                slot.speed_tx = 0.0;
                slot.speed_rx = 0.0;
                let msg = if let Some(detail) = slot.last_error.as_deref() {
                    let clean = clean_engine_error(detail);
                    format!("xray-core exited (code {code}): {clean}")
                } else {
                    format!("[{name}] xray-core sidecar exited unexpectedly (code {code})")
                };
                slot.last_error = Some(msg.clone());
                self.last_error = Some(msg.clone());
                out.logs.push(LogMessage {
                    level: OrchestratorLevel::Err,
                    text: msg.clone(),
                });
                if *auto_connect_pending {
                    *auto_connect_pending = false;
                    out.notify_auto_connect_error = Some(msg);
                }
            }
        }

        for (name, code) in exited_slots {
            out.any_transitioned = true;
            if let Some(slot) = self.slots.get_mut(&name) {
                if slot.oc_bridge_mode && slot.oc_bridge_ready {
                    router_backend_lost = true;
                }
                slot.oc_bridge_ready = false;
                slot.engine = None;
                slot.connected_at = None;
                slot.speed_tx = 0.0;
                slot.speed_rx = 0.0;
                if slot.conn == ConnState::Disconnecting || code == 0 {
                    slot.conn = ConnState::Disconnected;
                } else {
                    slot.conn = ConnState::Error;
                    let msg = format!("[{name}] engine exited with code {code}");
                    slot.last_error = Some(msg.clone());
                    self.last_error = Some(msg.clone());
                    out.logs.push(LogMessage {
                        level: OrchestratorLevel::Err,
                        text: msg.clone(),
                    });
                    if *auto_connect_pending {
                        *auto_connect_pending = false;
                        out.notify_auto_connect_error = Some(msg);
                    }
                }
            }
        }

        if router_backend_lost && self.router_engine.is_some() {
            let has_healthy_router_slot = self.slots.values().any(|s| {
                !matches!(
                    s.conn,
                    ConnState::Error | ConnState::Disconnected | ConnState::Disconnecting
                ) && (s.engine.is_none() || (s.oc_bridge_mode && s.oc_bridge_ready))
            });
            if has_healthy_router_slot {
                let primary = self.effective_primary().unwrap_or_default();
                let _ = self.rebuild_master_router(&primary, rt, &mut out.logs);
            } else {
                self.stop_master_router();
                proxy::set_system_proxy(false, "");
            }
        }

        // Check disconnect deadlines (flush usage first so pending bytes are never lost)
        let timed_out: Vec<String> = self
            .slots
            .iter()
            .filter_map(|(k, s)| {
                s.disconnect_at
                    .filter(|d| Instant::now() >= *d)
                    .map(|_| k.clone())
            })
            .collect();
        if !timed_out.is_empty() {
            self.flush_usage(store);
        }
        let had_timed_out = !timed_out.is_empty();
        for name in timed_out {
            if let Some(mut slot) = self.slots.remove(&name) {
                if let Some(mut xray) = slot.xray_sidecar.take() {
                    xray.kill();
                }
                if let Some(mut eng) = slot.engine.take() {
                    eng.kill();
                }
            }
            out.any_transitioned = true;
            out.logs.push(LogMessage {
                level: OrchestratorLevel::Info,
                text: format!("[{name}] engine stopped."),
            });
        }
        if had_timed_out && self.slots.is_empty() && self.router_engine.is_none() {
            proxy::set_system_proxy(false, "");
        }

        // 2. Drain master sing-box router events
        let mut router_events = Vec::new();
        let router_exited = if let Some(ref mut r) = self.router_engine {
            while let Ok(ev) = r.rx.try_recv() {
                router_events.push(ev);
            }
            let ex = r.try_exit();
            if ex.is_some() {
                router_events.extend(r.drain_remaining(Duration::from_millis(180)));
            }
            ex
        } else {
            None
        };

        let mut should_probe_delay = false;
        for ev in router_events {
            match ev {
                EngineEvent::Status(s) => {
                    if s == "CONNECTED" {
                        out.any_transitioned = true;
                        *auto_connect_pending = false;
                        should_probe_delay = true;
                        for (slot_name, slot) in self.slots.iter_mut() {
                            if slot.engine.is_none()
                                && self.profile_to_outbound.contains_key(slot_name)
                                && matches!(
                                    slot.conn,
                                    ConnState::Connecting
                                        | ConnState::Authenticating
                                        | ConnState::Establishing
                                )
                            {
                                slot.conn = ConnState::Connected;
                                slot.connected_at = Some(Instant::now());
                                slot.last_error = None;
                            }
                        }
                        out.logs.push(LogMessage {
                            level: OrchestratorLevel::Ok,
                            text: "sing-box tunnel router connected.".to_string(),
                        });
                    }
                }
                EngineEvent::Stats { tx, rx } => {
                    self.record_router_stats(selected, tx, rx, Vec::new(), Vec::new());
                }
                EngineEvent::RouterStats {
                    tx,
                    rx,
                    per_outbound,
                    per_app_outbound,
                } => {
                    self.record_router_stats(selected, tx, rx, per_outbound, per_app_outbound);
                }
                EngineEvent::AdblockHit { domain, reason } => {
                    let primary_lbl = self
                        .effective_primary()
                        .unwrap_or_else(|| selected.to_string());
                    self.adblock
                        .record_blocked(&domain, &primary_lbl, None, &reason);
                }
                EngineEvent::Log(line) => {
                    let lvl = classify_line(&line);
                    if lvl == OrchestratorLevel::Err {
                        self.last_error = Some(line.clone());
                        self.last_router_error = Some(line.clone());
                    }
                    out.logs.push(LogMessage {
                        level: lvl,
                        text: line,
                    });
                }
                EngineEvent::Info(_, _) => {}
            }
        }
        if should_probe_delay {
            self.trigger_clash_delay_probe();
        }

        if let Some(code) = router_exited {
            self.stop_master_router();
            proxy::set_system_proxy(false, "");
            out.any_transitioned = true;
            let err_msg = if let Some(detail) = self.last_router_error.take() {
                let clean = clean_engine_error(&detail);
                format!("sing-box exited (code {code}): {clean}")
            } else {
                format!("sing-box router exited unexpectedly (code {code}).")
            };
            self.last_error = Some(err_msg.clone());
            out.logs.push(LogMessage {
                level: OrchestratorLevel::Err,
                text: err_msg.clone(),
            });
            for slot in self.slots.values_mut() {
                if slot.engine.is_none() {
                    if let Some(mut xray) = slot.xray_sidecar.take() {
                        xray.kill();
                    }
                    slot.conn = ConnState::Error;
                    slot.connected_at = None;
                    slot.speed_tx = 0.0;
                    slot.speed_rx = 0.0;
                    slot.last_error = Some(err_msg.clone());
                }
            }
            if *auto_connect_pending {
                *auto_connect_pending = false;
                out.notify_auto_connect_error = Some(err_msg);
            }
        }

        // Flush pending usage before pruning cleanly disconnected slots
        if self.slots.values().any(|s| s.conn == ConnState::Disconnected && (s.pending_tx > 0 || s.pending_rx > 0)) {
            self.flush_usage(store);
        }
        let had_disconnected = self.slots.values().any(|s| s.conn == ConnState::Disconnected);
        self.slots.retain(|_, s| s.conn != ConnState::Disconnected);
        if had_disconnected && self.slots.is_empty() && self.router_engine.is_none() {
            proxy::set_system_proxy(false, "");
        }

        if (self.slots.values().any(|s| s.pending_tx > 0 || s.pending_rx > 0)
            || !self.pending_app_traffic.is_empty())
            && self.last_flush.elapsed() >= Duration::from_secs(5)
        {
            self.flush_usage(store);
        }

        out
    }

    fn record_slot_stats(&mut self, name: &str, tx: u64, rx: u64) {
        let now = Instant::now();
        let has_router = self.router_engine.is_some();
        let mut dtx_for_apps = 0u64;
        let mut drx_for_apps = 0u64;
        let mut bridge = false;

        if let Some(slot) = self.slots.get_mut(name) {
            bridge = slot.oc_bridge_mode;
            if bridge && has_router {
                return;
            }
            if let Some(prev) = slot.last_sample {
                let dt = now.duration_since(prev).as_secs_f64().max(0.001);
                let dtx = tx.saturating_sub(slot.last_tx);
                let drx = rx.saturating_sub(slot.last_rx);
                slot.speed_tx = dtx as f64 * 8.0 / 1_000_000.0 / dt;
                slot.speed_rx = drx as f64 * 8.0 / 1_000_000.0 / dt;
                slot.peak_tx = slot.peak_tx.max(slot.speed_tx);
                slot.peak_rx = slot.peak_rx.max(slot.speed_rx);
                if !bridge {
                    slot.pending_tx += dtx;
                    slot.pending_rx += drx;
                }
                dtx_for_apps = dtx;
                drx_for_apps = drx;
            }
            slot.last_tx = tx;
            slot.last_rx = rx;
            slot.last_sample = Some(now);
            slot.session_tx = tx;
            slot.session_rx = rx;
        }

        if !bridge {
            self.push_aggregate_spark(name, dtx_for_apps, drx_for_apps);
        }
    }

    fn record_router_stats(
        &mut self,
        selected: &str,
        mut tx: u64,
        mut rx: u64,
        per_outbound: Vec<(String, u64, u64)>,
        per_app_outbound: Vec<(String, String, u64, u64)>,
    ) {
        // Also drain ShaperRouter exact byte counters so throttled/proxied traffic always shows real stats.
        let mut shaper_tx_sum = 0u64;
        let mut shaper_rx_sum = 0u64;
        let mut shaper_deltas = Vec::new();
        if let Some(ref shaper) = self.shaper {
            for (prof, exe, atx, arx) in shaper.drain_byte_deltas() {
                shaper_tx_sum += atx;
                shaper_rx_sum += arx;
                shaper_deltas.push((prof, exe, atx, arx));
            }
        }
        if tx <= self.router_last_tx && shaper_tx_sum > 0 {
            tx = self.router_last_tx + shaper_tx_sum;
        }
        if rx <= self.router_last_rx && shaper_rx_sum > 0 {
            rx = self.router_last_rx + shaper_rx_sum;
        }

        let now = Instant::now();
        let dt = self
            .router_last_sample
            .map(|prev| now.duration_since(prev).as_secs_f64().max(0.001))
            .unwrap_or(1.0);
        let dtx = tx.saturating_sub(self.router_last_tx);
        let drx = rx.saturating_sub(self.router_last_rx);
        self.router_speed_tx = dtx as f64 * 8.0 / 1_000_000.0 / dt;
        self.router_speed_rx = drx as f64 * 8.0 / 1_000_000.0 / dt;
        self.router_last_tx = tx;
        self.router_last_rx = rx;
        self.router_last_sample = Some(now);

        let primary = self.effective_primary().unwrap_or_else(|| {
            if self.slots.contains_key(selected) {
                selected.to_string()
            } else {
                self.slots
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| selected.to_string())
            }
        });

        let mut slot_step_bytes: HashMap<String, (u64, u64)> = HashMap::new();
        let (rem_tx, rem_rx) = if !per_outbound.is_empty() || !per_app_outbound.is_empty() {
            let mut attributed_tx = 0u64;
            let mut attributed_rx = 0u64;
            for (tag, otx, orx) in per_outbound {
                attributed_tx += otx;
                attributed_rx += orx;
                if let Some(prof) = self.outbound_to_profile.get(&tag).cloned() {
                    if let Some(slot) = self.slots.get_mut(&prof) {
                        if slot.engine.is_none() || slot.oc_bridge_mode {
                            slot.session_tx += otx;
                            slot.session_rx += orx;
                            slot.pending_tx += otx;
                            slot.pending_rx += orx;
                            let sb = slot_step_bytes.entry(prof).or_insert((0, 0));
                            sb.0 += otx;
                            sb.1 += orx;
                        }
                    }
                }
            }
            for (tag, exe, atx, arx) in per_app_outbound {
                if !exe.is_empty()
                    && exe != "Proxy / Tunneled Traffic"
                    && !is_internal_vpn_process(&exe)
                {
                    let s = self.session_app_traffic.entry(exe.clone()).or_insert((0, 0));
                    s.0 += atx;
                    s.1 += arx;
                    if let Some(prof) = self.outbound_to_profile.get(&tag) {
                        let p = self
                            .pending_app_traffic
                            .entry((prof.clone(), exe))
                            .or_insert((0, 0));
                        p.0 += atx;
                        p.1 += arx;
                    }
                }
            }
            (
                dtx.saturating_sub(attributed_tx),
                drx.saturating_sub(attributed_rx),
            )
        } else {
            for (prof, exe, atx, arx) in shaper_deltas {
                if let Some(slot) = self.slots.get_mut(&prof) {
                    if slot.engine.is_none() || slot.oc_bridge_mode {
                        slot.session_tx += atx;
                        slot.session_rx += arx;
                        slot.pending_tx += atx;
                        slot.pending_rx += arx;
                        let sb = slot_step_bytes.entry(prof.clone()).or_insert((0, 0));
                        sb.0 += atx;
                        sb.1 += arx;
                    }
                }
                if !exe.is_empty()
                    && exe != "Proxy / Tunneled Traffic"
                    && !is_internal_vpn_process(&exe)
                {
                    let s = self.session_app_traffic.entry(exe.clone()).or_insert((0, 0));
                    s.0 += atx;
                    s.1 += arx;
                    let p = self.pending_app_traffic.entry((prof, exe)).or_insert((0, 0));
                    p.0 += atx;
                    p.1 += arx;
                }
            }
            (
                dtx.saturating_sub(shaper_tx_sum),
                drx.saturating_sub(shaper_rx_sum),
            )
        };

        if let Some(slot) = self.slots.get_mut(&primary) {
            if slot.engine.is_none() || slot.oc_bridge_mode {
                slot.pending_tx += rem_tx;
                slot.pending_rx += rem_rx;
                slot.session_tx += rem_tx;
                slot.session_rx += rem_rx;
                let sb = slot_step_bytes.entry(primary.clone()).or_insert((0, 0));
                sb.0 += rem_tx;
                sb.1 += rem_rx;
            }
        }

        for slot in self.slots.values_mut() {
            if slot.engine.is_none() || slot.oc_bridge_mode {
                let (stx, srx) = slot_step_bytes.get(&slot.name).copied().unwrap_or((0, 0));
                slot.speed_tx = stx as f64 * 8.0 / 1_000_000.0 / dt;
                slot.speed_rx = srx as f64 * 8.0 / 1_000_000.0 / dt;
                slot.peak_tx = slot.peak_tx.max(slot.speed_tx);
                slot.peak_rx = slot.peak_rx.max(slot.speed_rx);
            }
        }

        self.push_aggregate_spark(&primary, rem_tx, rem_rx);
    }

    fn push_aggregate_spark(&mut self, profile_for_os_samples: &str, dtx: u64, drx: u64) {
        let (tot_tx, tot_rx) = self.total_speeds();
        self.peak_tx = self.peak_tx.max(tot_tx);
        self.peak_rx = self.peak_rx.max(tot_rx);

        if self.spark_tx.len() >= SPARK_MAX {
            self.spark_tx.pop_front();
        }
        if self.spark_rx.len() >= SPARK_MAX {
            self.spark_rx.pop_front();
        }
        self.spark_tx.push_back(tot_tx as f32);
        self.spark_rx.push_back(tot_rx as f32);

        if dtx > 0 || drx > 0 {
            let app_deltas = self.app_tracker.sample(dtx, drx);
            for (exe, atx, arx) in app_deltas {
                if is_internal_vpn_process(&exe) {
                    continue;
                }
                let s = self.session_app_traffic.entry(exe.clone()).or_insert((0, 0));
                s.0 += atx;
                s.1 += arx;
                let p = self
                    .pending_app_traffic
                    .entry((profile_for_os_samples.to_string(), exe))
                    .or_insert((0, 0));
                p.0 += atx;
                p.1 += arx;
            }
        }
    }
}

pub fn classify_line(line: &str) -> OrchestratorLevel {
    let l = line.to_lowercase();
    if l.contains("error") || l.contains("failed") || l.contains("fatal") {
        OrchestratorLevel::Err
    } else if l.contains("connected") || l.contains("established") || l.contains("succeeded") {
        OrchestratorLevel::Ok
    } else if l.contains("warn") || l.contains("retry") || l.contains("timeout") {
        OrchestratorLevel::Warn
    } else {
        OrchestratorLevel::Info
    }
}

fn clean_engine_error(line: &str) -> String {
    let mut s = line.trim();
    for prefix in [
        "ERROR:",
        "[sing-box]",
        "[xray]",
        "LOG:",
    ] {
        loop {
            let trimmed = s.trim_start();
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                s = rest.trim_start();
            } else {
                break;
            }
        }
    }
    if let Some(idx) = s.find("FATAL") {
        s = &s[idx..];
    } else if let Some(idx) = s.find("ERROR ") {
        s = &s[idx..];
    }
    s.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_primary_stays_stable_and_falls_back_on_disconnect() {
        let mut orch = TunnelOrchestrator::new(true, std::env::temp_dir().join("oc_orch_test_1"));
        assert_eq!(orch.effective_primary(), None);

        let mut s_alpha = TunnelSlot::new("Alpha".into(), Profile::default(), false);
        s_alpha.conn = ConnState::Establishing;
        orch.slots.insert("Alpha".into(), s_alpha);

        let mut s_beta = TunnelSlot::new("Beta".into(), Profile::default(), false);
        s_beta.conn = ConnState::Connected;
        orch.slots.insert("Beta".into(), s_beta);

        orch.set_preferred_primary(Some("Beta".into()));
        assert_eq!(orch.effective_primary().as_deref(), Some("Beta"));

        // Adding another active slot does not steal primary from Beta.
        let mut s_gamma = TunnelSlot::new("Gamma".into(), Profile::default(), false);
        s_gamma.conn = ConnState::Connected;
        orch.slots.insert("Gamma".into(), s_gamma);
        assert_eq!(orch.effective_primary().as_deref(), Some("Beta"));

        // If Beta fails, falls back to first connected slot (Gamma), else first active (Alpha).
        orch.slots.get_mut("Beta").unwrap().conn = ConnState::Error;
        assert_eq!(orch.effective_primary().as_deref(), Some("Gamma"));

        orch.slots.get_mut("Gamma").unwrap().conn = ConnState::Disconnected;
        assert_eq!(orch.effective_primary().as_deref(), Some("Alpha"));
    }

    #[test]
    fn assigned_apps_for_slot_resolves_target_profile_and_secondary_rules() {
        let mut orch = TunnelOrchestrator::new(true, std::env::temp_dir().join("oc_orch_test_2"));

        let mut p_primary = Profile::default();
        p_primary.set_app_policy(
            "chrome.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                ..Default::default()
            },
        );
        p_primary.set_app_policy(
            "override_sec.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                ..Default::default()
            },
        );

        let mut p_secondary = Profile {
            protocol: ProtocolMode::WireGuard,
            ..Default::default()
        };
        p_secondary.set_app_policy(
            "firefox.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                ..Default::default()
            },
        );
        p_secondary.set_app_policy(
            "steam.exe",
            AppPolicy {
                route: AppRouteAction::Direct,
                ..Default::default()
            },
        );
        p_secondary.set_app_policy(
            "override_sec.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                ..Default::default()
            },
        );

        let mut s1 = TunnelSlot::new("Primary".into(), p_primary.clone(), true);
        s1.conn = ConnState::Connected;
        orch.slots.insert("Primary".into(), s1);

        let mut s2 = TunnelSlot::new("Secondary".into(), p_secondary.clone(), false);
        s2.conn = ConnState::Connected;
        orch.slots.insert("Secondary".into(), s2);

        orch.set_preferred_primary(Some("Primary".into()));

        let mut profiles = BTreeMap::new();
        profiles.insert("Primary".to_string(), p_primary);
        profiles.insert("Secondary".to_string(), p_secondary);

        let mut global = BTreeMap::new();
        global.insert(
            "discord.exe".to_string(),
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Secondary".into()),
                ..Default::default()
            },
        );
        global.insert(
            "vlc.exe".to_string(),
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Primary".into()),
                ..Default::default()
            },
        );
        global.insert(
            "blocked.exe".to_string(),
            AppPolicy {
                route: AppRouteAction::Block,
                target_profile: Some("Secondary".into()),
                ..Default::default()
            },
        );

        assert_eq!(
            orch.assigned_apps_for_slot("Secondary", &profiles, &global),
            vec!["discord.exe".to_string(), "firefox.exe".to_string()]
        );
        assert_eq!(
            orch.assigned_apps_for_slot("Primary", &profiles, &global),
            vec!["vlc.exe".to_string()]
        );
    }

    #[test]
    fn internal_vpn_processes_are_filtered_from_stats_and_assigned_apps() {
        let mut orch = TunnelOrchestrator::new(true, std::env::temp_dir().join("oc_orch_test_3"));
        orch.outbound_to_profile
            .insert("backend-0".into(), "Primary".into());

        let mut p_primary = Profile::default();
        p_primary.set_app_policy(
            "sing-box.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Primary".into()),
                ..Default::default()
            },
        );
        p_primary.set_app_policy(
            "openconnect_core.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Primary".into()),
                ..Default::default()
            },
        );
        p_primary.set_app_policy(
            "chrome.exe",
            AppPolicy {
                route: AppRouteAction::Vpn,
                target_profile: Some("Primary".into()),
                ..Default::default()
            },
        );
        let mut profiles = BTreeMap::new();
        profiles.insert("Primary".to_string(), p_primary.clone());

        let mut s1 = TunnelSlot::new("Primary".into(), p_primary, true);
        s1.conn = ConnState::Connected;
        orch.slots.insert("Primary".into(), s1);
        orch.set_preferred_primary(Some("Primary".into()));

        assert_eq!(
            orch.assigned_apps_for_slot("Primary", &profiles, &BTreeMap::new()),
            vec!["chrome.exe".to_string()]
        );

        orch.record_router_stats(
            "Primary",
            1000,
            2000,
            vec![("backend-0".into(), 1000, 2000)],
            vec![
                ("backend-0".into(), "sing-box.exe".into(), 300, 400),
                ("backend-0".into(), "openconnect_core.exe".into(), 200, 300),
                ("backend-0".into(), "OpenConnect.exe".into(), 100, 100),
                ("backend-0".into(), "chrome.exe".into(), 400, 1200),
            ],
        );

        assert!(!orch.session_app_traffic.contains_key("sing-box.exe"));
        assert!(!orch.session_app_traffic.contains_key("openconnect_core.exe"));
        assert!(!orch.session_app_traffic.contains_key("OpenConnect.exe"));
        assert_eq!(
            orch.session_app_traffic.get("chrome.exe").copied(),
            Some((400, 1200))
        );
        assert!(
            !orch
                .pending_app_traffic
                .keys()
                .any(|(_, exe)| is_internal_vpn_process(exe))
        );
    }
}
