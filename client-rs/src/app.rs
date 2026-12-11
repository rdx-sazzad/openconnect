use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use eframe::egui;

use crate::engine;
use crate::orchestrator::{
    ConnState, LogMessage, OrchestratorLevel, RouterRuntimeSettings, TunnelOrchestrator,
};
use crate::platform;
use crate::policy::{
    self, AppPolicy, AppRouteAction, DefaultRoute, PolicyScope, ResolvedAppTarget,
};
use crate::profiles::{Profile, Profiles, ProtocolMode};
use crate::store::{AppSettings, RoutingMode, Store};
use crate::v2ray::{Subscription, SubscriptionFetchResult};
use crate::widgets;
use crate::win_host;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    History,
    Logs,
}

pub(crate) type Conn = ConnState;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Level {
    Info,
    Ok,
    Warn,
    Err,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LogSource {
    Core,
    SingBox,
    Xray,
    Adblock,
}

impl LogSource {
    pub(crate) fn detect(line: &str) -> Self {
        let lower = line.to_ascii_lowercase();
        if lower.contains("[sing-box]") || lower.contains("sing-box") {
            Self::SingBox
        } else if lower.contains("[xray]") || lower.contains("xray-core") {
            Self::Xray
        } else if lower.contains("adblock") || lower.contains("blocklist") {
            Self::Adblock
        } else {
            Self::Core
        }
    }

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Core => "CORE",
            Self::SingBox => "SING-BOX",
            Self::Xray => "XRAY",
            Self::Adblock => "ADBLOCK",
        }
    }
}

pub(crate) struct LogEntry {
    pub(crate) time: String,
    pub(crate) level: Level,
    pub(crate) source: LogSource,
    pub(crate) text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditorSubTab {
    General,
    Dns,
    SplitTunnel,
    Adblock,
    AppRules,
}

impl EditorSubTab {
    pub(crate) const ALL: [EditorSubTab; 5] = [
        EditorSubTab::General,
        EditorSubTab::Dns,
        EditorSubTab::SplitTunnel,
        EditorSubTab::Adblock,
        EditorSubTab::AppRules,
    ];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Dns => "DNS",
            Self::SplitTunnel => "Split Tunnel",
            Self::Adblock => "Adblock",
            Self::AppRules => "App Rules",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    General,
    Network,
    Routing,
    Subscriptions,
    Cores,
}

impl SettingsTab {
    pub(crate) const ALL: [SettingsTab; 5] = [
        SettingsTab::General,
        SettingsTab::Network,
        SettingsTab::Routing,
        SettingsTab::Subscriptions,
        SettingsTab::Cores,
    ];

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Network => "Network",
            Self::Routing => "Routing Matrix",
            Self::Subscriptions => "Subscriptions",
            Self::Cores => "Cores & Data",
        }
    }
}

pub(crate) struct AppConfigDraft {
    pub(crate) exe_name: String,
    pub(crate) editable_exe: bool,
    pub(crate) scope: PolicyScope,
    pub(crate) policy: AppPolicy,
    pub(crate) target_profile_buf: String,
    pub(crate) custom_dns_buf: String,
    pub(crate) adblock_choice: i8,
    pub(crate) has_existing_profile: bool,
    pub(crate) has_existing_global: bool,
    pub(crate) exe_path: Option<PathBuf>,
    pub(crate) unified_mode: bool,
}

pub(crate) struct SelectAppModal {
    pub(crate) search: String,
    pub(crate) running_apps: Vec<(String, Option<String>)>,
    pub(crate) pick_rx: Option<std::sync::mpsc::Receiver<Option<(String, PathBuf)>>>,
    pub(crate) opened_at: Instant,
}

pub(crate) struct QuickImportModal {
    pub(crate) raw_text: String,
    pub(crate) group_name: String,
    pub(crate) opened_at: Instant,
    pub(crate) pick_rx: Option<Receiver<Vec<PathBuf>>>,
    /// `(display_filename, file_stem, utf8_contents)` for files loaded from disk or drag-and-drop.
    pub(crate) loaded_files: Vec<(String, String, String)>,
    pub(crate) load_errors: Vec<String>,
    pub(crate) force_raw_xray_json: bool,
}

pub struct App {
    state: Rc<RefCell<AppState>>,
}

pub(crate) struct AppState {
    pub(crate) ctx: egui::Context,
    pub(crate) main_hwnd: isize,

    pub(crate) tab: Tab,
    pub(crate) profiles: Profiles,
    pub(crate) selected: String,
    pub(crate) store: Store,
    pub(crate) settings: AppSettings,

    pub(crate) orchestrator: TunnelOrchestrator,
    pub(crate) engine_path: Option<(PathBuf, PathBuf)>,

    pub(crate) logs: VecDeque<LogEntry>,
    pub(crate) filter: Option<Level>,
    pub(crate) log_source_filter: Option<LogSource>,
    pub(crate) log_search: String,
    pub(crate) log_autoscroll: bool,

    pub(crate) sidebar_search: String,
    pub(crate) collapsed_groups: HashSet<String>,
    pub(crate) profile_latencies: HashMap<String, Option<u32>>,
    pub(crate) pending_ping_rx: Option<Receiver<(String, Option<u32>)>>,
    pub(crate) pending_sub_rx: Option<Receiver<Result<SubscriptionFetchResult, String>>>,
    pub(crate) pending_xray_dl_rx: Option<Receiver<Result<String, String>>>,
    pub(crate) pending_net_opt_rx: Option<Receiver<Result<platform::NetworkOptimizeReport, String>>>,
    pub(crate) pending_net_restore_rx: Option<Receiver<Result<String, String>>>,
    pub(crate) last_net_opt_summary: Option<String>,
    pub(crate) last_net_opt_host: Option<String>,

    pub(crate) show_settings: bool,
    pub(crate) settings_tab: SettingsTab,
    pub(crate) settings_port_buf: String,
    pub(crate) sub_draft_name: String,
    pub(crate) sub_draft_url: String,
    pub(crate) confirm_clear_history: bool,
    pub(crate) settings_import_pick_rx: Option<Receiver<Vec<PathBuf>>>,

    pub(crate) reduce_motion: bool,
    pub(crate) active_mode: ProtocolMode,
    pub(crate) routing_mode: RoutingMode,
    pub(crate) confirm_delete_profile: Option<String>,
    pub(crate) confirm_tls_connect: bool,
    pub(crate) pending_connect_target: Option<String>,
    pub(crate) is_new_profile: bool,
    pub(crate) editing: Option<(String, Profile)>,
    pub(crate) editor_tab: EditorSubTab,
    pub(crate) editor_port_buf: String,
    pub(crate) editor_wg_mtu_buf: String,
    pub(crate) editor_alter_id_buf: String,
    pub(crate) editor_hy2_up_buf: String,
    pub(crate) editor_hy2_down_buf: String,
    pub(crate) editor_split_domains: String,
    pub(crate) editor_split_cidrs: String,
    pub(crate) editor_ab_lists: String,
    pub(crate) editor_ab_allow: String,
    pub(crate) editor_ab_deny: String,
    pub(crate) editor_ping_ms: Option<Result<u32, String>>,
    pub(crate) editor_ping_rx: Option<Receiver<Option<u32>>>,
    pub(crate) editor_file_pick_rx: Option<Receiver<Option<PathBuf>>>,
    pub(crate) editor_file_pick_raw_json: bool,
    pub(crate) new_rule_exe: String,
    pub(crate) app_config_modal: Option<AppConfigDraft>,
    pub(crate) select_app_modal: Option<SelectAppModal>,
    pub(crate) quick_import_modal: Option<QuickImportModal>,
    pub(crate) session_added_apps: HashMap<String, Vec<String>>,
    pub(crate) show_adblock_log: bool,
    pub(crate) adblock_search: String,
    pub(crate) pending_blocklist_rx: Option<Receiver<Result<usize, String>>>,

    pub(crate) tab_changed_at: Instant,
    pub(crate) profile_changed_at: Instant,
    pub(crate) editor_opened_at: Instant,
    pub(crate) editor_proto: Option<ProtocolMode>,
    pub(crate) editor_proto_changed_at: Instant,
    pub(crate) del_modal_at: Instant,
    pub(crate) tls_modal_at: Instant,
    pub(crate) editing_name: String,
    pub(crate) show_password: bool,
    pub(crate) confirm_delete: bool,
    pub(crate) toast: Option<(String, Instant)>,

    pub(crate) admin: bool,
    pub(crate) autoconnect: bool,
    pub(crate) auto_connect_pending: bool,
    pub(crate) start_minimized_pending: bool,
    pub(crate) needs_fit_on_show: bool,
    pub(crate) frames_seen: u32,
    pub(crate) pending_exit: bool,
    pub(crate) tray: Option<crate::tray::Tray>,
    pub(crate) close_to_tray: bool,
    pub(crate) quitting: bool,
    pub(crate) last_toggle: String,
    pub(crate) last_tray_sync: Instant,
    pub(crate) last_geo_save: Instant,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        start_minimized: bool,
        connect_after: bool,
    ) -> Self {
        let state = AppState::new(cc, start_minimized, connect_after);
        let rc = Rc::new(RefCell::new(state));
        win_host::setup_message_window(&rc);
        if start_minimized {
            win_host::post_hide_startup_message();
        }
        Self { state: rc }
    }
}

impl AppState {
    fn new(
        cc: &eframe::CreationContext<'_>,
        start_minimized: bool,
        connect_after: bool,
    ) -> Self {
        crate::theme::install(&cc.egui_ctx);
        win_host::register_wake_ctx(&cc.egui_ctx);
        win_host::dark_titlebar(cc);

        let mut settings = AppSettings::load();
        let mut profiles = Profiles::load();

        // One-time seamless migration from legacy scattered per-profile rules to unified RoutingPolicy
        if !settings.routing_migrated_v2 {
            let mut migrated = settings.routing_policy.clone();
            crate::profiles::migrate_legacy_routing_policy(
                &profiles.map,
                &settings.global_app_rules,
                &settings.primary_profile,
                &mut migrated,
            );
            settings.routing_policy = migrated;
            settings.routing_migrated_v2 = true;
            settings.save();
        }

        if !start_minimized && settings.window_size.is_none() {
            win_host::fit_to_monitor(cc);
        }

        let active_mode = settings.active_mode;
        let auto_connect_target = profiles.auto_connect_profile();
        let selected = if let Some(ac) = &auto_connect_target {
            ac.clone()
        } else if profiles.map.contains_key(&settings.selected_profile) {
            settings.selected_profile.clone()
        } else if let Some(first) = profiles.map.keys().next() {
            first.clone()
        } else {
            profiles.ensure_mode_profile(active_mode)
        };
        let active_mode = profiles
            .map
            .get(&selected)
            .map(|p| p.protocol)
            .unwrap_or(settings.active_mode);
        let should_autoconnect = connect_after || auto_connect_target.is_some();
        let mut orchestrator = TunnelOrchestrator::new(
            settings.multi_profile_mode,
            crate::store::blocklists_dir(),
        );
        match &settings.routing_policy.default_route {
            DefaultRoute::Profile(name) if !name.trim().is_empty() => {
                orchestrator.set_preferred_primary(Some(name.clone()));
            }
            _ if !settings.primary_profile.trim().is_empty() => {
                orchestrator.set_preferred_primary(Some(settings.primary_profile.clone()));
            }
            _ => {}
        }

        let settings_port_buf = settings.local_proxy_port.to_string();
        let mut app = Self {
            ctx: cc.egui_ctx.clone(),
            main_hwnd: win_host::win32_hwnd_from_cc(cc),
            tab: Tab::Overview,
            profiles,
            selected,
            store: Store::open(),
            orchestrator,
            engine_path: engine::find_engine(),
            logs: VecDeque::new(),
            filter: None,
            log_source_filter: None,
            log_search: String::new(),
            log_autoscroll: settings.log_autoscroll,
            sidebar_search: String::new(),
            collapsed_groups: HashSet::new(),
            profile_latencies: HashMap::new(),
            pending_ping_rx: None,
            pending_sub_rx: None,
            pending_xray_dl_rx: None,
            pending_net_opt_rx: None,
            pending_net_restore_rx: None,
            last_net_opt_summary: None,
            last_net_opt_host: None,
            show_settings: false,
            settings_tab: SettingsTab::General,
            settings_port_buf,
            sub_draft_name: String::new(),
            sub_draft_url: String::new(),
            confirm_clear_history: false,
            settings_import_pick_rx: None,
            reduce_motion: settings.reduce_motion,
            active_mode,
            routing_mode: settings.routing_mode,
            confirm_delete_profile: None,
            confirm_tls_connect: false,
            pending_connect_target: None,
            is_new_profile: false,
            editing: None,
            editor_tab: EditorSubTab::General,
            editor_port_buf: String::new(),
            editor_wg_mtu_buf: String::new(),
            editor_alter_id_buf: String::new(),
            editor_hy2_up_buf: String::new(),
            editor_hy2_down_buf: String::new(),
            editor_split_domains: String::new(),
            editor_split_cidrs: String::new(),
            editor_ab_lists: String::new(),
            editor_ab_allow: String::new(),
            editor_ab_deny: String::new(),
            editor_ping_ms: None,
            editor_ping_rx: None,
            editor_file_pick_rx: None,
            editor_file_pick_raw_json: false,
            new_rule_exe: String::new(),
            app_config_modal: None,
            select_app_modal: None,
            quick_import_modal: None,
            session_added_apps: HashMap::new(),
            show_adblock_log: false,
            adblock_search: String::new(),
            pending_blocklist_rx: None,
            tab_changed_at: Instant::now() - Duration::from_secs(1),
            profile_changed_at: Instant::now() - Duration::from_secs(1),
            editor_opened_at: Instant::now() - Duration::from_secs(1),
            editor_proto: None,
            editor_proto_changed_at: Instant::now() - Duration::from_secs(1),
            del_modal_at: Instant::now() - Duration::from_secs(1),
            tls_modal_at: Instant::now() - Duration::from_secs(1),
            editing_name: String::new(),
            show_password: false,
            confirm_delete: false,
            toast: None,
            admin: platform::is_elevated(),
            autoconnect: should_autoconnect,
            auto_connect_pending: false,
            start_minimized_pending: start_minimized,
            needs_fit_on_show: start_minimized && settings.window_size.is_none(),
            frames_seen: 0,
            pending_exit: false,
            tray: None,
            close_to_tray: settings.close_to_tray,
            quitting: false,
            last_toggle: String::new(),
            last_tray_sync: Instant::now(),
            last_geo_save: Instant::now(),
            settings,
        };

        let wake_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(win_host::post_tray_tick_message);
        app.tray = crate::tray::Tray::new(&cc.egui_ctx, wake_cb);
        app.log(Level::Info, "OpenConnect ready.");
        if let Some(ref sb) = app.orchestrator.singbox_version {
            app.log(Level::Info, format!("[sing-box] detected core v{sb}."));
        }
        if let Some(ref xv) = app.orchestrator.xray_version {
            app.log(Level::Info, format!("[xray] detected xray-core {xv}."));
        }
        if app.tray.is_none() {
            app.log(Level::Warn, "System tray unavailable; using the window only.");
        }
        if app.engine_path.is_none() {
            app.log(
                Level::Warn,
                "Engine not found: openconnect_core missing next to the app or in bin/.",
            );
        }
        if !app.admin {
            app.log(
                Level::Warn,
                "Not elevated: TUN / OpenConnect adapters need administrator rights.",
            );
        } else if app.settings.auto_optimize_network {
            let host = app
                .profiles
                .map
                .get(&app.selected)
                .map(|p| p.server.clone())
                .filter(|s| !s.trim().is_empty());
            app.start_network_optimize(host, false, true);
        }
        if should_autoconnect {
            app.maybe_autoconnect();
        }
        app
    }

    pub(crate) fn conn(&self) -> Conn {
        self.orchestrator.aggregate_conn_state(&self.selected)
    }

    pub(crate) fn push_orch_logs(&mut self, logs: Vec<LogMessage>) {
        for entry in logs {
            let lvl = match entry.level {
                OrchestratorLevel::Info => Level::Info,
                OrchestratorLevel::Warn => Level::Warn,
                OrchestratorLevel::Err => Level::Err,
                OrchestratorLevel::Ok => Level::Ok,
            };
            self.log(lvl, entry.text);
        }
    }

    pub(crate) fn save_settings(&mut self) {
        self.settings.selected_profile = self.selected.clone();
        self.settings.active_mode = self.active_mode;
        self.settings.routing_mode = self.routing_mode;
        self.settings.reduce_motion = self.reduce_motion;
        self.settings.close_to_tray = self.close_to_tray;
        self.settings.log_autoscroll = self.log_autoscroll;
        self.settings.multi_profile_mode = self.orchestrator.multi_profile_mode;
        self.settings.primary_profile = self
            .orchestrator
            .primary_profile
            .clone()
            .unwrap_or_default();
        self.settings.save();
    }

    pub(crate) fn profile(&self) -> Option<&Profile> {
        self.profiles.map.get(&self.selected)
    }

    pub(crate) fn log(&mut self, level: Level, text: impl Into<String>) {
        if self.logs.len() >= 5000 {
            self.logs.pop_front();
        }
        let s = text.into();
        let source = LogSource::detect(&s);
        self.logs.push_back(LogEntry {
            time: Local::now().format("%H:%M:%S").to_string(),
            level,
            source,
            text: s,
        });
    }

    pub(crate) fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    pub(crate) fn today_total(&self) -> u64 {
        let (tx, rx) = self.store.total(1);
        tx + rx
    }

    pub(crate) fn any_modal_open(&self) -> bool {
        self.show_settings
            || self.editing.is_some()
            || self.confirm_delete_profile.is_some()
            || self.confirm_tls_connect
            || self.app_config_modal.is_some()
            || self.select_app_modal.is_some()
            || self.quick_import_modal.is_some()
            || self.show_adblock_log
    }

    // ------------------------------------------------------------------ keyboard & lifecycle

    fn keyboard(&mut self, ctx: &egui::Context) {
        let text_focused = ctx.wants_keyboard_input();
        let (k1, k2, k3, k_comma, k_esc, k_space, k_q, k_v) = ctx.input(|i| {
            let cmd = i.modifiers.command;
            (
                cmd && i.key_pressed(egui::Key::Num1),
                cmd && i.key_pressed(egui::Key::Num2),
                cmd && i.key_pressed(egui::Key::Num3),
                cmd && i.key_pressed(egui::Key::Comma),
                i.key_pressed(egui::Key::Escape),
                cmd && i.key_pressed(egui::Key::Space),
                cmd && i.key_pressed(egui::Key::Q),
                cmd && i.key_pressed(egui::Key::V),
            )
        });
        if k1 && self.tab != Tab::Overview {
            self.tab = Tab::Overview;
            self.tab_changed_at = Instant::now();
        }
        if k2 && self.tab != Tab::History {
            self.tab = Tab::History;
            self.tab_changed_at = Instant::now();
        }
        if k3 && self.tab != Tab::Logs {
            self.tab = Tab::Logs;
            self.tab_changed_at = Instant::now();
        }
        if k_comma && !self.any_modal_open() {
            self.show_settings = true;
            self.settings_port_buf = self.settings.local_proxy_port.to_string();
        }
        if k_v && !text_focused && !self.any_modal_open() {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(clip) = cb.get_text() {
                    if !clip.trim().is_empty() {
                        self.open_quick_import_modal(clip);
                    }
                }
            }
        }
        if k_esc {
            // Dismiss only the topmost open modal instead of wiping stacked editors/modals at once.
            if self.confirm_delete_profile.is_some() {
                self.confirm_delete_profile = None;
            } else if self.confirm_tls_connect {
                self.confirm_tls_connect = false;
                self.pending_connect_target = None;
            } else if self.app_config_modal.is_some() {
                self.app_config_modal = None;
            } else if self.select_app_modal.is_some() {
                self.select_app_modal = None;
            } else if self.quick_import_modal.is_some() {
                self.quick_import_modal = None;
            } else if self.show_adblock_log {
                self.show_adblock_log = false;
            } else if self.editing.is_some() {
                if self.is_new_profile {
                    if let Some(p) = self.profiles.map.get(&self.selected) {
                        self.active_mode = p.protocol;
                    }
                }
                self.editing = None;
                self.is_new_profile = false;
                self.confirm_delete = false;
                self.editor_file_pick_rx = None;
            } else if self.show_settings {
                self.show_settings = false;
            } else if self.confirm_clear_history {
                self.confirm_clear_history = false;
            }
        }
        if k_space && !text_focused {
            match self.conn() {
                Conn::Connected
                | Conn::Connecting
                | Conn::Authenticating
                | Conn::Establishing => self.disconnect(),
                Conn::Disconnecting => {}
                _ => self.connect(ctx),
            }
        }
        if k_q {
            self.request_quit(ctx);
        }
    }

    fn maybe_autoconnect(&mut self) {
        if !self.autoconnect {
            return;
        }
        self.autoconnect = false;
        self.auto_connect_pending = true;
        let ctx = self.ctx.clone();
        if self.orchestrator.multi_profile_mode {
            let targets = self.profiles.auto_connect_profiles();
            if !targets.is_empty() {
                for t in targets {
                    self.connect_profile_named(&ctx, t, true);
                }
                return;
            }
        }
        self.connect_internal(&ctx, true);
    }

    pub(crate) fn tick_background(&mut self) {
        let ctx = self.ctx.clone();
        self.pump_tray(&ctx);
        if self.pending_exit {
            return;
        }
        if self.autoconnect {
            self.maybe_autoconnect();
        }
        self.pump(&ctx);
        self.sync_tray();
    }

    fn capture_window_geometry(&mut self, ctx: &egui::Context) {
        if !win_host::is_main_window_visible(self.main_hwnd) {
            return;
        }
        let (outer, inner) = ctx.input(|i| (i.viewport().outer_rect, i.viewport().inner_rect));
        let mut changed = false;
        if let Some(ir) = inner {
            if ir.width() >= 700.0 && ir.height() >= 420.0 {
                let sz = [ir.width().round(), ir.height().round()];
                if self.settings.window_size != Some(sz) {
                    self.settings.window_size = Some(sz);
                    changed = true;
                }
            }
        }
        if let Some(or) = outer {
            if or.left().is_finite()
                && or.top().is_finite()
                && or.left() > -1000.0
                && or.top() > -1000.0
            {
                let pos = [or.left().round(), or.top().round()];
                if self.settings.window_pos != Some(pos) {
                    self.settings.window_pos = Some(pos);
                    changed = true;
                }
            }
        }
        if changed && self.last_geo_save.elapsed() >= Duration::from_secs(2) {
            self.last_geo_save = Instant::now();
            self.save_settings();
        }
    }

    pub(crate) fn shutdown(&mut self) {
        if self.orchestrator.has_connected_or_working() {
            let logs = self.orchestrator.disconnect_all(&self.store);
            self.push_orch_logs(logs);
            let deadline = Instant::now() + Duration::from_millis(450);
            while Instant::now() < deadline {
                let any_disconnecting = self.orchestrator.slots.values_mut().any(|s| {
                    s.engine
                        .as_mut()
                        .map(|e| e.try_exit().is_none())
                        .unwrap_or(false)
                });
                if !any_disconnecting {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }
        self.orchestrator.force_kill_all(&self.store);
        self.auto_connect_pending = false;
        self.save_settings();
        self.flush_usage();
    }

    pub(crate) fn request_quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        self.capture_window_geometry(ctx);
        self.shutdown();
        if win_host::is_main_window_visible(self.main_hwnd) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            self.tray = None;
            self.pending_exit = true;
        }
    }

    pub(crate) fn show_window(&mut self, ctx: &egui::Context) {
        self.start_minimized_pending = false;
        win_host::show_main_window_hwnd(self.main_hwnd, ctx);
        if self.needs_fit_on_show {
            self.needs_fit_on_show = false;
            win_host::fit_hwnd_to_monitor(self.main_hwnd);
        }
    }

    fn pump_tray(&mut self, ctx: &egui::Context) {
        if win_host::poll_wake_signal() {
            self.show_window(ctx);
        }
        let actions = self.tray.as_ref().map(|t| t.drain()).unwrap_or_default();
        for action in actions {
            match action {
                crate::tray::TrayAction::Show => {
                    self.show_window(ctx);
                }
                crate::tray::TrayAction::Toggle => match self.conn() {
                    Conn::Connected
                    | Conn::Connecting
                    | Conn::Authenticating
                    | Conn::Establishing
                    | Conn::Disconnecting => self.disconnect(),
                    _ => self.connect(ctx),
                },
                crate::tray::TrayAction::ConnectProfile(name) => {
                    if let Some(p) = self.profiles.map.get(&name) {
                        self.selected = name.clone();
                        self.active_mode = p.protocol;
                        self.save_settings();
                    }
                    let slot_conn = self.orchestrator.slot_conn(&name);
                    if slot_conn == Conn::Connected
                        || matches!(
                            slot_conn,
                            Conn::Connecting | Conn::Authenticating | Conn::Establishing
                        )
                    {
                        self.disconnect_profile_named(&name);
                    } else {
                        self.connect_profile_named(ctx, name, false);
                    }
                }
                crate::tray::TrayAction::SetRoutingMode(mode) => {
                    if self.routing_mode != mode {
                        self.routing_mode = mode;
                        self.save_settings();
                        self.apply_live_profile_changes();
                        self.toast(format!("Routing mode set to {}.", mode.label()));
                    }
                }
                crate::tray::TrayAction::PauseAdblock5m => {
                    self.toggle_adblock_pause_5m();
                }
                crate::tray::TrayAction::Quit => {
                    self.request_quit(ctx);
                    if self.pending_exit {
                        break;
                    }
                }
            }
        }
    }

    fn sync_tray(&mut self) {
        if self.tray.is_none() || self.last_tray_sync.elapsed() < Duration::from_millis(500) {
            return;
        }
        self.last_tray_sync = Instant::now();

        let conn = self.conn();
        let icon_state = match conn {
            Conn::Connected => crate::icon::IconState::Connected,
            Conn::Connecting | Conn::Authenticating | Conn::Establishing => {
                crate::icon::IconState::Connecting
            }
            Conn::Disconnected | Conn::Disconnecting => crate::icon::IconState::Disconnected,
            Conn::Error => crate::icon::IconState::Error,
        };

        let toggle = match conn {
            Conn::Connected
            | Conn::Connecting
            | Conn::Authenticating
            | Conn::Establishing
            | Conn::Disconnecting => "Disconnect",
            _ => "Connect",
        };
        if toggle != self.last_toggle {
            self.last_toggle = toggle.to_string();
        }

        let (speed_tx, speed_rx) = self.orchestrator.total_speeds();
        let (session_tx, session_rx) = self.orchestrator.total_session_bytes();
        let (rx_v, rx_u) = policy::format_throughput(speed_rx, self.settings.preferred_speed_unit);
        let (tx_v, tx_u) = policy::format_throughput(speed_tx, self.settings.preferred_speed_unit);

        let tooltip = match conn {
            Conn::Connected => {
                let connected_at = self
                    .orchestrator
                    .slots
                    .get(&self.selected)
                    .and_then(|s| s.connected_at)
                    .or_else(|| {
                        self.orchestrator
                            .slots
                            .values()
                            .filter_map(|s| s.connected_at)
                            .min()
                    });
                let elapsed = connected_at
                    .map(|t| {
                        let s = t.elapsed().as_secs();
                        format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
                    })
                    .unwrap_or_else(|| "00:00:00".to_string());
                let count = self.orchestrator.connected_count();
                let header = if count > 1 {
                    format!("OpenConnect · {count} Tunnels ({elapsed})")
                } else {
                    format!("OpenConnect · Connected ({elapsed})")
                };
                let mut lines = vec![
                    header,
                    format!("↓ {rx_v} {rx_u}   ↑ {tx_v} {tx_u}"),
                    format!(
                        "Session: ↓ {}  ↑ {}",
                        widgets::fmt_bytes(session_rx),
                        widgets::fmt_bytes(session_tx)
                    ),
                ];
                if let Some(ip) = self
                    .orchestrator
                    .slots
                    .get(&self.selected)
                    .and_then(|s| s.assigned_ip.as_ref())
                    .or_else(|| {
                        self.orchestrator
                            .slots
                            .values()
                            .find_map(|s| s.assigned_ip.as_ref())
                    })
                {
                    lines.push(format!("IP: {ip}"));
                }
                lines.join("\n")
            }
            Conn::Connecting => "OpenConnect — connecting…".to_string(),
            Conn::Authenticating => "OpenConnect — authenticating…".to_string(),
            Conn::Establishing => "OpenConnect — setting up tunnel…".to_string(),
            Conn::Disconnecting => "OpenConnect — disconnecting…".to_string(),
            Conn::Error => {
                if let Some(err) = &self.orchestrator.last_error {
                    format!("OpenConnect — error: {err}")
                } else {
                    "OpenConnect — connection failed".to_string()
                }
            }
            Conn::Disconnected => "OpenConnect — disconnected".to_string(),
        };

        let prof_list: Vec<(String, bool)> = self
            .profiles
            .map
            .keys()
            .map(|n| (n.clone(), self.orchestrator.slot_conn(n) == Conn::Connected))
            .collect();
        let adblock_paused = self.orchestrator.adblock.is_paused();
        let routing_mode = self.routing_mode;

        if let Some(tray) = self.tray.as_mut() {
            tray.set_state(icon_state);
            tray.sync_menu_state(toggle, &prof_list, routing_mode, adblock_paused);
            tray.set_tooltip(&tooltip);
        }
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if self.quitting || !self.close_to_tray || self.tray.is_none() {
            return;
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.capture_window_geometry(ctx);
            win_host::hide_main_window_hwnd(self.main_hwnd, ctx);
        }
    }

    pub(crate) fn elevate(&mut self, ctx: &egui::Context, connect_after: bool) {
        // Shut down active engines & clear system proxy BEFORE spawning the elevated instance
        // so the two processes never race on files, ports, or OS proxy settings.
        self.shutdown();
        win_host::release_single_instance_guard();
        if platform::relaunch_elevated(connect_after, false) {
            self.quitting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            if let Some(guard) = win_host::try_acquire_single_instance() {
                win_host::install_single_instance_guard(guard);
                win_host::register_wake_ctx(ctx);
            }
            self.toast("Elevation was cancelled.");
        }
    }

    // ------------------------------------------------------------------ async pumps & engine

    fn pump(&mut self, ctx: &egui::Context) {
        // 1. Blocklist update completion
        if let Some(rx) = self.pending_blocklist_rx.take() {
            match rx.try_recv() {
                Ok(Ok(count)) => {
                    self.log(Level::Ok, format!("updated adblock lists ({count} entries)."));
                    self.toast(format!("Blocklists updated ({count} rules)."));
                    self.apply_live_profile_changes();
                }
                Ok(Err(e)) => {
                    self.log(Level::Warn, format!("blocklist update: {e}"));
                    self.toast(e);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_blocklist_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 2. Streaming batch TCP ping results
        if let Some(rx) = self.pending_ping_rx.take() {
            let mut disconnected = false;
            loop {
                match rx.try_recv() {
                    Ok((name, ms)) => {
                        self.profile_latencies.insert(name, ms);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if disconnected {
                self.toast("Latency check complete.");
            } else {
                self.pending_ping_rx = Some(rx);
            }
        }

        // 3. Single-profile editor inline ping
        if let Some(rx) = self.editor_ping_rx.take() {
            match rx.try_recv() {
                Ok(Some(ms)) => {
                    self.editor_ping_ms = Some(Ok(ms));
                }
                Ok(None) => {
                    self.editor_ping_ms = Some(Err("timeout".to_string()));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.editor_ping_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 4. Subscription sync completion
        if let Some(rx) = self.pending_sub_rx.take() {
            match rx.try_recv() {
                Ok(Ok(res)) => {
                    let added = self
                        .profiles
                        .sync_subscription(&res.sub_id, &res.sub_name, res.nodes);
                    let count = added.len();
                    if let Some(sub) = self
                        .settings
                        .subscriptions
                        .iter_mut()
                        .find(|s| s.id == res.sub_id)
                    {
                        sub.last_updated = Some(res.fetched_at);
                        sub.node_count = count;
                        if res.upload_bytes > 0 {
                            sub.upload_bytes = res.upload_bytes;
                        }
                        if res.download_bytes > 0 {
                            sub.download_bytes = res.download_bytes;
                        }
                        if res.total_bytes > 0 {
                            sub.total_bytes = res.total_bytes;
                        }
                        if res.expire_ts > 0 {
                            sub.expire_ts = res.expire_ts;
                        }
                    }
                    self.save_settings();
                    self.log(
                        Level::Ok,
                        format!("synced subscription '{}' ({count} nodes).", res.sub_name),
                    );
                    self.toast(format!("Synced '{}': {count} nodes.", res.sub_name));
                }
                Ok(Err(err)) => {
                    self.log(Level::Err, format!("subscription sync failed: {err}"));
                    self.toast(format!("Sync failed: {err}"));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_sub_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 5. On-demand xray-core download completion
        if let Some(rx) = self.pending_xray_dl_rx.take() {
            match rx.try_recv() {
                Ok(Ok(msg)) => {
                    self.orchestrator.refresh_core_versions();
                    self.log(Level::Ok, format!("[xray] {msg}"));
                    self.toast(msg);
                }
                Ok(Err(err)) => {
                    self.log(Level::Err, format!("[xray] install failed: {err}"));
                    self.toast(format!("xray-core install failed: {err}"));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_xray_dl_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 5b. Settings "Import Config / Backup" native file picker
        if let Some(rx) = self.settings_import_pick_rx.take() {
            match rx.try_recv() {
                Ok(paths) => {
                    if !paths.is_empty() {
                        self.show_settings = false;
                        self.load_files_into_quick_import(paths);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.settings_import_pick_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 5c. Windows Network Optimizer completion
        if let Some(rx) = self.pending_net_opt_rx.take() {
            match rx.try_recv() {
                Ok(Ok(report)) => {
                    if report.changes.is_empty() {
                        let summary = match report.adapter {
                            Some(ref a) => format!("Optimal ({a}: MTU, RSC & power already tuned)"),
                            None => "Network settings already optimal.".to_string(),
                        };
                        self.last_net_opt_summary = Some(summary.clone());
                        self.log(Level::Info, format!("[optimizer] {summary}"));
                    } else {
                        let summary = report.changes.join("; ");
                        self.last_net_opt_summary = Some(summary.clone());
                        self.log(Level::Ok, format!("[optimizer] Applied: {summary}"));
                        self.toast(format!("Network optimized: {summary}"));
                    }
                }
                Ok(Err(err)) => {
                    self.last_net_opt_summary = Some(err.clone());
                    self.log(Level::Warn, format!("[optimizer] {err}"));
                    self.toast(err);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_net_opt_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 5d. Windows Network Defaults Restore completion
        if let Some(rx) = self.pending_net_restore_rx.take() {
            match rx.try_recv() {
                Ok(Ok(msg)) => {
                    self.last_net_opt_summary = Some(msg.clone());
                    self.last_net_opt_host = None;
                    self.log(Level::Info, format!("[optimizer] {msg}"));
                    self.toast(msg);
                }
                Ok(Err(err)) => {
                    self.log(Level::Warn, format!("[optimizer] {err}"));
                    self.toast(err);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_net_restore_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
            }
        }

        // 6. Pump tunnel orchestrator
        let rt = RouterRuntimeSettings::from_settings(&self.settings, self.routing_mode);
        let out = self.orchestrator.pump(
            &self.selected,
            rt,
            &self.store,
            &mut self.auto_connect_pending,
        );
        for (prof, ms) in out.delay_results {
            if ms.is_some() {
                self.profile_latencies.insert(prof, ms);
            }
        }
        self.push_orch_logs(out.logs);
        for t in out.toasts {
            self.toast(t);
        }
        if let Some(detail) = out.notify_auto_connect_error {
            self.trigger_auto_connect_failure(&detail);
        }

        // Re-enable native sing-box adblocking automatically when a 5-minute pause expires
        if self.orchestrator.adblock.take_expired_pause() {
            self.log(Level::Info, "adblock 5-minute pause expired; resuming protection.");
            self.apply_live_profile_changes();
        }

        let any_connecting = self.orchestrator.slots.values().any(|s| {
            matches!(
                s.conn,
                Conn::Connecting | Conn::Authenticating | Conn::Establishing
            )
        });
        let any_async = self.pending_ping_rx.is_some()
            || self.pending_sub_rx.is_some()
            || self.pending_xray_dl_rx.is_some()
            || self.pending_blocklist_rx.is_some()
            || self.pending_net_opt_rx.is_some()
            || self.pending_net_restore_rx.is_some()
            || self.editor_ping_rx.is_some()
            || self.editor_file_pick_rx.is_some()
            || self.settings_import_pick_rx.is_some()
            || self
                .quick_import_modal
                .as_ref()
                .is_some_and(|m| m.pick_rx.is_some())
            || self
                .select_app_modal
                .as_ref()
                .is_some_and(|m| m.pick_rx.is_some());

        if any_connecting {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else if self.orchestrator.has_connected_or_working()
            || any_async
            || self.orchestrator.adblock.is_paused()
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        if let Some((_, at)) = &self.toast {
            if at.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            }
        }
    }

    pub(crate) fn flush_usage(&mut self) {
        self.orchestrator.flush_usage(&self.store);
    }

    fn trigger_auto_connect_failure(&mut self, detail: &str) {
        self.auto_connect_pending = false;
        self.log(Level::Err, format!("auto-connect failed: {detail}"));
        self.toast(format!("Auto-connect failed: {detail}"));
        let body = if detail.trim().is_empty() {
            format!("Failed to auto-connect '{}'.", self.selected)
        } else {
            format!("{}: {}", self.selected, detail.trim())
        };
        win_host::notify_failure(
            self.tray.as_ref(),
            "OpenConnect — Auto-connect failed",
            &body,
        );
    }

    pub(crate) fn connect(&mut self, ctx: &egui::Context) {
        self.auto_connect_pending = false;
        self.connect_internal(ctx, false);
    }

    pub(crate) fn connect_internal(&mut self, ctx: &egui::Context, skip_tls_prompt: bool) {
        let name = self
            .pending_connect_target
            .take()
            .unwrap_or_else(|| self.selected.clone());
        self.connect_profile_named(ctx, name, skip_tls_prompt);
    }

    pub(crate) fn connect_profile_named(
        &mut self,
        ctx: &egui::Context,
        name: String,
        skip_tls_prompt: bool,
    ) {
        let Some(profile) = self.profiles.map.get(&name).cloned() else {
            if self.auto_connect_pending {
                self.trigger_auto_connect_failure("Selected auto-connect profile was not found.");
            }
            return;
        };

        let needs_admin = profile.protocol == ProtocolMode::OpenConnect
            || self.routing_mode != RoutingMode::System;
        if needs_admin && !self.admin {
            if self.auto_connect_pending {
                self.orchestrator.last_error =
                    Some("Administrator privileges required for tunnel.".to_string());
                self.trigger_auto_connect_failure(
                    "Administrator privileges are required to establish the tunnel.",
                );
                return;
            }
            self.toast("Restarting with administrator rights…");
            self.elevate(ctx, true);
            return;
        }

        if profile.protocol != ProtocolMode::XrayRaw && profile.server.trim().is_empty() {
            if self.auto_connect_pending {
                self.orchestrator.last_error = Some("Server address is empty.".to_string());
                self.trigger_auto_connect_failure("Server address is empty.");
                return;
            }
            self.toast("Server address is empty.");
            self.open_editor_for(&name);
            return;
        }
        if !skip_tls_prompt && profile.no_cert_check {
            self.pending_connect_target = Some(name);
            self.confirm_tls_connect = true;
            self.tls_modal_at = Instant::now();
            return;
        }

        if profile.adblock.enabled && self.settings.blocklist_auto_update {
            let (_, _, files, last_upd) = self.orchestrator.adblock.stats();
            if files == 0 && last_upd.is_none() && self.pending_blocklist_rx.is_none() {
                self.start_update_blocklists(profile.adblock.custom_lists.clone());
            }
        }

        if self.admin && self.settings.auto_optimize_network {
            let target_host = profile.server.trim().to_string();
            let host_opt = if target_host.is_empty() {
                None
            } else {
                Some(target_host)
            };
            if self.last_net_opt_host != host_opt && self.pending_net_opt_rx.is_none() {
                self.start_network_optimize(host_opt, false, true);
            }
        }

        let rt = RouterRuntimeSettings::from_settings(&self.settings, self.routing_mode);
        match self.orchestrator.connect_profile(
            &name,
            profile,
            rt,
            &self.engine_path,
            self.admin,
            &self.store,
        ) {
            Ok(logs) => {
                self.push_orch_logs(logs);
            }
            Err(e) => {
                self.orchestrator.last_error = Some(e.clone());
                self.log(Level::Err, e.clone());
                if self.auto_connect_pending {
                    self.trigger_auto_connect_failure(&e);
                } else {
                    self.toast(e);
                }
            }
        }
    }

    pub(crate) fn disconnect(&mut self) {
        self.auto_connect_pending = false;
        let sel = self.selected.clone();
        if self.orchestrator.slots.contains_key(&sel) {
            self.disconnect_profile_named(&sel);
        } else {
            self.disconnect_all();
        }
    }

    pub(crate) fn disconnect_profile_named(&mut self, name: &str) {
        self.session_added_apps.remove(name);
        let rt = RouterRuntimeSettings::from_settings(&self.settings, self.routing_mode);
        let logs = self.orchestrator.disconnect_profile(name, &self.store, rt);
        self.push_orch_logs(logs);
    }

    pub(crate) fn disconnect_all(&mut self) {
        self.session_added_apps.clear();
        let logs = self.orchestrator.disconnect_all(&self.store);
        self.push_orch_logs(logs);
    }

    pub(crate) fn set_default_route(&mut self, target: DefaultRoute) {
        self.settings.routing_policy.default_route = target.clone();
        if let DefaultRoute::Profile(ref p) = target {
            self.orchestrator.set_preferred_primary(Some(p.clone()));
        }
        self.save_settings();

        if self.orchestrator.has_connected_or_working() {
            let rt = RouterRuntimeSettings::from_settings(&self.settings, self.routing_mode);
            match self.orchestrator.apply_default_route_live(&target, rt) {
                Ok((hot, logs)) => {
                    self.push_orch_logs(logs);
                    let lbl = target.label(self.orchestrator.effective_primary().as_deref());
                    if hot {
                        self.toast(format!("Default route -> {lbl} (instant)."));
                    } else {
                        self.toast(format!("Default route -> {lbl}."));
                    }
                }
                Err(e) => {
                    self.log(Level::Err, e.clone());
                    self.toast(e);
                }
            }
        } else {
            let lbl = target.label(self.orchestrator.effective_primary().as_deref());
            self.toast(format!("Default route set to {lbl}."));
        }
    }

    pub(crate) fn apply_live_profile_changes(&mut self) {
        for (name, slot) in self.orchestrator.slots.iter_mut() {
            if let Some(prof) = self.profiles.map.get(name) {
                slot.profile = prof.clone();
            }
        }
        let sel = self.selected.clone();
        if let Some(prof) = self.profiles.map.get(&sel).cloned() {
            let mut logs = Vec::new();
            let rt = RouterRuntimeSettings::from_settings(&self.settings, self.routing_mode);
            let res = self
                .orchestrator
                .apply_profile_changes(&sel, &prof, rt, &mut logs);
            self.push_orch_logs(logs);
            if let Err(e) = res {
                self.toast(e);
            }
        }
    }

    pub(crate) fn toggle_adblock_pause_5m(&mut self) {
        if self.orchestrator.adblock.is_paused() {
            self.orchestrator.adblock.resume();
            self.log(Level::Info, "adblock resumed.");
            self.toast("Adblock resumed.");
        } else {
            self.orchestrator
                .adblock
                .pause_for(Duration::from_secs(5 * 60));
            self.log(Level::Warn, "adblock paused for 5 minutes.");
            self.toast("Adblock paused for 5 minutes.");
        }
        if self.orchestrator.has_connected_or_working() {
            self.apply_live_profile_changes();
        }
    }

    pub(crate) fn start_update_blocklists(&mut self, custom_urls: Vec<String>) {
        if self.pending_blocklist_rx.is_some() {
            self.toast("Filter list update already in progress…");
            return;
        }
        self.pending_blocklist_rx = Some(self.orchestrator.adblock.spawn_update_lists(custom_urls));
        self.log(Level::Info, "updating adblock filter lists…");
        self.toast("Updating adblock filter lists…");
    }

    pub(crate) fn start_ping_all(&mut self) {
        if self.pending_ping_rx.is_some() {
            self.toast("Latency test already running…");
            return;
        }
        let targets: Vec<(String, String, u16)> = self
            .profiles
            .map
            .iter()
            .filter(|(_, p)| !p.server.trim().is_empty())
            .map(|(n, p)| (n.clone(), p.server.clone(), p.effective_port()))
            .collect();
        if targets.is_empty() {
            self.toast("No profiles with a server host to ping.");
            return;
        }
        self.pending_ping_rx = Some(crate::v2ray::spawn_batch_latency_test(targets));
        self.toast("Testing server latency…");
    }

    pub(crate) fn start_sync_subscription(&mut self, sub: &Subscription) {
        if self.pending_sub_rx.is_some() {
            self.toast("Subscription sync already in progress…");
            return;
        }
        self.pending_sub_rx = Some(crate::v2ray::spawn_fetch_subscription(sub.clone()));
        self.log(Level::Info, format!("syncing subscription '{}'…", sub.name));
        self.toast(format!("Syncing '{}'…", sub.name));
    }

    pub(crate) fn start_download_xray(&mut self) {
        if self.pending_xray_dl_rx.is_some() {
            self.toast("xray-core download already in progress…");
            return;
        }
        let dest = engine::preferred_bin_dir();
        self.pending_xray_dl_rx = Some(crate::v2ray::spawn_download_xray_core(dest));
        self.log(Level::Info, "[xray] downloading latest xray-core release…");
        self.toast("Downloading xray-core…");
    }

    pub(crate) fn start_network_optimize(
        &mut self,
        target_host: Option<String>,
        allow_nic_reset: bool,
        silent: bool,
    ) {
        if self.pending_net_opt_rx.is_some() {
            if !silent {
                self.toast("Network optimizer is already running…");
            }
            return;
        }
        self.last_net_opt_host = target_host.clone();
        self.pending_net_opt_rx = Some(platform::spawn_optimize_network(
            target_host,
            allow_nic_reset,
        ));
        if !silent {
            self.log(
                Level::Info,
                "[optimizer] probing Path MTU, Wi-Fi RSC & wireless power settings…",
            );
            self.toast("Optimizing Windows network settings…");
        }
    }

    pub(crate) fn start_restore_network_defaults(&mut self) {
        if self.pending_net_restore_rx.is_some() {
            return;
        }
        self.pending_net_restore_rx = Some(platform::spawn_restore_network_defaults());
        self.toast("Restoring Windows network defaults…");
    }

    // ------------------------------------------------------------------ per-app routing & lookup

    pub(crate) fn mark_session_app_top(&mut self, profile_name: &str, exe: &str) {
        let key = policy::normalize_app_key(exe);
        if key.is_empty() || policy::is_internal_vpn_process(&key) {
            return;
        }
        let list = self
            .session_added_apps
            .entry(profile_name.to_string())
            .or_default();
        list.retain(|k| k != &key);
        list.insert(0, key);
    }

    pub(crate) fn lookup_app_policy(&self, exe: &str) -> AppPolicy {
        if self.orchestrator.multi_profile_mode {
            return self
                .settings
                .routing_policy
                .get(exe)
                .cloned()
                .unwrap_or_default();
        }
        if let Some(prof) = self.profile() {
            return prof.effective_app_policy(exe, &self.settings.global_app_rules);
        }
        let key = policy::normalize_app_key(exe);
        self.settings
            .global_app_rules
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn set_unified_app_target(&mut self, exe: &str, target: ResolvedAppTarget) {
        let key = policy::normalize_app_key(exe);
        if key.is_empty() || policy::is_internal_vpn_process(&key) {
            return;
        }
        self.settings
            .routing_policy
            .set_app_target(&key, target.clone());
        self.save_settings();
        self.apply_live_profile_changes();
        let desc = match target {
            ResolvedAppTarget::Default => "Default route".to_string(),
            ResolvedAppTarget::Direct => "Direct (bypass)".to_string(),
            ResolvedAppTarget::Block => "Blocked".to_string(),
            ResolvedAppTarget::Profile(p) => format!("tunnel '{p}'"),
        };
        self.toast(format!("{key} -> {desc}"));
    }

    pub(crate) fn gather_select_app_candidates(&self) -> Vec<(String, Option<String>)> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out: Vec<(String, Option<String>)> = Vec::new();

        for (exe, path) in platform::list_running_applications() {
            let key = policy::normalize_app_key(&exe);
            if key.is_empty()
                || key.eq_ignore_ascii_case("System / Network")
                || key.eq_ignore_ascii_case("System Idle")
                || key.eq_ignore_ascii_case("System")
                || policy::is_internal_vpn_process(&key)
            {
                continue;
            }
            if seen.insert(key.clone()) {
                out.push((key, path));
            }
        }

        for exe in self.orchestrator.session_app_traffic.keys() {
            let key = policy::normalize_app_key(exe);
            if key.is_empty()
                || exe.trim().eq_ignore_ascii_case("System / Network")
                || exe.trim().eq_ignore_ascii_case("System Idle")
                || exe.trim().eq_ignore_ascii_case("System")
                || policy::is_internal_vpn_process(&key)
            {
                continue;
            }
            if seen.insert(key.clone()) {
                let path = self
                    .orchestrator
                    .app_tracker
                    .cached_exe_path(exe)
                    .map(str::to_string);
                out.push((key, path));
            }
        }

        out.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
        out
    }

    pub(crate) fn open_select_app_modal(&mut self) {
        let running_apps = self.gather_select_app_candidates();
        self.select_app_modal = Some(SelectAppModal {
            search: String::new(),
            running_apps,
            pick_rx: None,
            opened_at: Instant::now(),
        });
    }

    pub(crate) fn open_quick_import_modal(&mut self, initial_text: String) {
        self.quick_import_modal = Some(QuickImportModal {
            raw_text: initial_text,
            group_name: String::new(),
            opened_at: Instant::now(),
            pick_rx: None,
            loaded_files: Vec::new(),
            load_errors: Vec::new(),
            force_raw_xray_json: false,
        });
    }

    pub(crate) fn load_files_into_quick_import(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let (new_files, new_errors) = crate::v2ray::read_config_files(&paths);

        if let Some(modal) = self.quick_import_modal.as_mut() {
            modal.loaded_files.extend(new_files);
            modal.load_errors.extend(new_errors);
            if modal.loaded_files.len() == 1 {
                modal.raw_text = modal.loaded_files[0].2.clone();
            } else if modal.loaded_files.len() > 1 {
                modal.raw_text.clear();
            }
        } else {
            let raw_text = if new_files.len() == 1 {
                new_files[0].2.clone()
            } else {
                String::new()
            };
            self.quick_import_modal = Some(QuickImportModal {
                raw_text,
                group_name: String::new(),
                opened_at: Instant::now(),
                pick_rx: None,
                loaded_files: new_files,
                load_errors: new_errors,
                force_raw_xray_json: false,
            });
        }
    }

    pub(crate) fn apply_config_file_to_profile(
        &mut self,
        path: &PathBuf,
        prof: &mut Profile,
        raw_xray_only: bool,
    ) {
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                self.toast(format!("Cannot read {file_name}: {e}"));
                return;
            }
        };

        if raw_xray_only {
            let trimmed = content.trim().trim_start_matches('\u{feff}').trim();
            prof.protocol = ProtocolMode::XrayRaw;
            prof.v2ray.engine_preference = crate::v2ray::CoreEnginePreference::XrayCore;
            prof.v2ray.raw_json = trimmed.to_string();
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(host) = crate::v2ray::extract_json_server_hint(&val) {
                    prof.server = host;
                }
            }
            if prof.server.trim().is_empty() {
                prof.server = "xray-json".to_string();
            }
            if prof.port == 0 {
                prof.port = 443;
            }
            if (self.editing_name.trim().is_empty() || self.is_new_profile) && !stem.is_empty() {
                self.editing_name = stem;
            }
            self.sync_editor_buffers_from(prof);
            self.toast(format!("Loaded raw Xray JSON from {file_name}."));
            return;
        }

        let parsed = crate::v2ray::parse_import_bundle_named(
            &content,
            if stem.is_empty() { None } else { Some(stem.as_str()) },
            false,
        );
        if let Some((parsed_name, parsed_prof)) = parsed.into_iter().next() {
            if self.editing_name.trim().is_empty() || self.is_new_profile {
                self.editing_name = parsed_name;
            }
            *prof = parsed_prof;
            self.sync_editor_buffers_from(prof);
            self.toast(format!("Loaded profile from {file_name}."));
        } else {
            self.toast(format!(
                "{file_name} does not contain a recognized JSON / WireGuard / URI config."
            ));
        }
    }

    pub(crate) fn select_and_add_app(&mut self, exe: &str, exe_path: Option<PathBuf>) {
        let key = policy::normalize_app_key(exe);
        if key.is_empty() || policy::is_internal_vpn_process(&key) {
            self.toast("Cannot add internal VPN or empty application name.");
            return;
        }
        let sel = self.selected.clone();
        self.mark_session_app_top(&sel, &key);

        if self.orchestrator.multi_profile_mode {
            let mut pol = self
                .settings
                .routing_policy
                .get(&key)
                .cloned()
                .unwrap_or_default();
            pol.route = AppRouteAction::Vpn;
            pol.target_profile = Some(sel.clone());
            if let Some(ref p) = exe_path {
                pol.exe_path = Some(p.display().to_string());
            }
            self.settings.routing_policy.set(&key, pol);
            self.save_settings();
            self.apply_live_profile_changes();
            self.toast(format!("Routed {key} via '{sel}'."));
        } else {
            if let Some(p) = self.profiles.map.get_mut(&sel) {
                let mut pol = p.get_app_policy(&key).cloned().unwrap_or_default();
                pol.route = AppRouteAction::Vpn;
                if let Some(ref ep) = exe_path {
                    pol.exe_path = Some(ep.display().to_string());
                }
                p.set_app_policy(&key, pol);
            }
            self.profiles.save();
            self.apply_live_profile_changes();
            self.toast(format!("Added rule for {key}."));
        }
    }

    pub(crate) fn open_app_config_modal(&mut self, exe_name: &str, editable_exe: bool) {
        let key = policy::normalize_app_key(exe_name);
        let unified_mode = self.orchestrator.multi_profile_mode;

        let (scope, policy, has_prof, has_glob) = if unified_mode {
            let existing = self.settings.routing_policy.get(&key).cloned();
            (
                PolicyScope::Global,
                existing.clone().unwrap_or_default(),
                false,
                existing.is_some(),
            )
        } else {
            let prof_pol = self
                .profile()
                .and_then(|p| p.get_app_policy(&key))
                .cloned();
            let glob_pol = self.settings.global_app_rules.get(&key).cloned();
            let scope = if prof_pol.is_some() || glob_pol.is_none() {
                PolicyScope::Profile
            } else {
                PolicyScope::Global
            };
            let pol = match scope {
                PolicyScope::Profile => prof_pol.clone().unwrap_or_default(),
                PolicyScope::Global => glob_pol.clone().unwrap_or_default(),
            };
            (scope, pol, prof_pol.is_some(), glob_pol.is_some())
        };

        let mut pol = policy;
        if pol.bandwidth.down_bytes_per_sec == 0 && pol.bandwidth.up_bytes_per_sec == 0 {
            pol.bandwidth.display_unit = self.settings.preferred_speed_unit;
        }
        let target_profile_buf = pol.target_profile.clone().unwrap_or_default();
        let custom_dns_buf = pol.custom_dns.clone().unwrap_or_default();
        let adblock_choice = match pol.adblock_override {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        let exe_path = pol
            .exe_path
            .as_deref()
            .map(PathBuf::from)
            .or_else(|| {
                self.orchestrator
                    .app_tracker
                    .cached_exe_path(&key)
                    .map(PathBuf::from)
            });

        self.app_config_modal = Some(AppConfigDraft {
            exe_name: key,
            editable_exe,
            scope,
            policy: pol,
            target_profile_buf,
            custom_dns_buf,
            adblock_choice,
            has_existing_profile: has_prof,
            has_existing_global: has_glob,
            exe_path,
            unified_mode,
        });
    }

    pub(crate) fn handle_app_table_action(
        &mut self,
        action: widgets::AppTableAction,
        ctx: &egui::Context,
    ) {
        match action {
            widgets::AppTableAction::Configure(exe) => {
                self.open_app_config_modal(&exe, false);
            }
            widgets::AppTableAction::SetAppTarget(exe, target) => {
                self.set_unified_app_target(&exe, target);
            }
            widgets::AppTableAction::ToggleQuickBypass(exe) => {
                let key = policy::normalize_app_key(&exe);
                if self.orchestrator.multi_profile_mode {
                    let cur = self.settings.routing_policy.effective_target(&key);
                    let next = if cur == ResolvedAppTarget::Direct {
                        ResolvedAppTarget::Default
                    } else {
                        ResolvedAppTarget::Direct
                    };
                    self.set_unified_app_target(&key, next);
                } else {
                    let sel = self.selected.clone();
                    if let Some(prof) = self.profiles.map.get_mut(&sel) {
                        let mut pol = prof.get_app_policy(&key).cloned().unwrap_or_default();
                        pol.route = if pol.route == AppRouteAction::Direct {
                            AppRouteAction::Default
                        } else {
                            AppRouteAction::Direct
                        };
                        prof.set_app_policy(&key, pol);
                    }
                    self.profiles.save();
                    self.apply_live_profile_changes();
                    self.toast(format!("Updated bypass routing for {key}."));
                }
            }
            widgets::AppTableAction::TogglePauseLimit(exe) => {
                let key = policy::normalize_app_key(&exe);
                if self.orchestrator.multi_profile_mode {
                    let mut pol = self
                        .settings
                        .routing_policy
                        .get(&key)
                        .cloned()
                        .unwrap_or_default();
                    pol.bandwidth.paused = !pol.bandwidth.paused;
                    self.settings.routing_policy.set(&key, pol);
                    self.save_settings();
                } else {
                    let sel = self.selected.clone();
                    if let Some(prof) = self.profiles.map.get_mut(&sel) {
                        if let Some(mut pol) = prof.get_app_policy(&key).cloned() {
                            pol.bandwidth.paused = !pol.bandwidth.paused;
                            prof.set_app_policy(&key, pol);
                        }
                    }
                    self.profiles.save();
                }
                self.apply_live_profile_changes();
                self.toast(format!("Toggled speed cap pause for {key}."));
            }
            widgets::AppTableAction::BlockApp(exe) => {
                let key = policy::normalize_app_key(&exe);
                if self.orchestrator.multi_profile_mode {
                    self.set_unified_app_target(&key, ResolvedAppTarget::Block);
                } else {
                    let sel = self.selected.clone();
                    if let Some(prof) = self.profiles.map.get_mut(&sel) {
                        let mut pol = prof.get_app_policy(&key).cloned().unwrap_or_default();
                        pol.route = AppRouteAction::Block;
                        prof.set_app_policy(&key, pol);
                    }
                    self.profiles.save();
                    self.apply_live_profile_changes();
                    self.toast(format!("Blocked network traffic for {key}."));
                }
            }
            widgets::AppTableAction::ResetRule(exe) => {
                let key = policy::normalize_app_key(&exe);
                if self.orchestrator.multi_profile_mode {
                    self.settings.routing_policy.remove(&key);
                    self.save_settings();
                } else {
                    let sel = self.selected.clone();
                    if let Some(prof) = self.profiles.map.get_mut(&sel) {
                        prof.remove_app_policy(&key);
                    }
                    self.settings.global_app_rules.remove(&key);
                    self.profiles.save();
                    self.save_settings();
                }
                self.apply_live_profile_changes();
                self.toast(format!("Reset rules for {key} to default."));
            }
            widgets::AppTableAction::CopyName(exe) => {
                ctx.copy_text(exe.clone());
                self.toast(format!("Copied '{exe}'."));
            }
            widgets::AppTableAction::OpenFolder(exe) => {
                let cached = self.lookup_app_policy(&exe).exe_path.or_else(|| {
                    self.orchestrator
                        .app_tracker
                        .cached_exe_path(&exe)
                        .map(str::to_string)
                });
                if let Some(pb) =
                    platform::resolve_process_display_path(&exe, cached.as_deref())
                {
                    platform::reveal_file(&pb);
                    return;
                }
                self.toast("Executable folder unknown for this process.");
            }
            widgets::AppTableAction::ToggleAppTunnel(_)
            | widgets::AppTableAction::SwitchLockedApp(_, _) => {}
        }
    }

    // ------------------------------------------------------------------ editor helpers

    pub(crate) fn sync_editor_buffers_from(&mut self, profile: &Profile) {
        self.editor_port_buf = if profile.port > 0 {
            profile.port.to_string()
        } else {
            String::new()
        };
        self.editor_wg_mtu_buf = if profile.wg_mtu > 0 {
            profile.wg_mtu.to_string()
        } else {
            String::new()
        };
        self.editor_alter_id_buf = profile.v2ray.alter_id.to_string();
        self.editor_hy2_up_buf = if profile.v2ray.hy2_up_mbps > 0 {
            profile.v2ray.hy2_up_mbps.to_string()
        } else {
            String::new()
        };
        self.editor_hy2_down_buf = if profile.v2ray.hy2_down_mbps > 0 {
            profile.v2ray.hy2_down_mbps.to_string()
        } else {
            String::new()
        };
        self.editor_split_domains = policy::format_list_lines(&profile.split_tunnel.domains);
        self.editor_split_cidrs = policy::format_list_lines(&profile.split_tunnel.cidrs);
        self.editor_ab_lists = policy::format_list_lines(&profile.adblock.custom_lists);
        self.editor_ab_allow = policy::format_list_lines(&profile.adblock.allowlist);
        self.editor_ab_deny = policy::format_list_lines(&profile.adblock.denylist);
        self.editor_ping_ms = None;
        self.editor_ping_rx = None;
        self.new_rule_exe.clear();
    }

    pub(crate) fn open_editor_for(&mut self, name: &str) {
        let profile = self
            .profiles
            .map
            .get(name)
            .cloned()
            .unwrap_or_default();
        self.selected = name.to_string();
        self.editing_name = name.to_string();
        self.show_password = false;
        self.confirm_delete = false;
        self.is_new_profile = false;
        self.editor_tab = EditorSubTab::General;
        self.sync_editor_buffers_from(&profile);
        self.editor_opened_at = Instant::now();
        self.editor_proto = Some(profile.protocol);
        self.editor_proto_changed_at = Instant::now() - Duration::from_secs(1);
        self.editor_file_pick_rx = None;
        self.editor_file_pick_raw_json = false;
        self.editing = Some((name.to_string(), profile));
    }

    pub(crate) fn open_new_profile_editor(&mut self, proto: ProtocolMode) {
        self.is_new_profile = true;
        self.editing_name = String::new();
        self.show_password = false;
        self.confirm_delete = false;
        self.editor_tab = EditorSubTab::General;
        let mut new_prof = Profile::default();
        new_prof.protocol = proto;
        new_prof.port = proto.default_port();
        new_prof.default_bandwidth.display_unit = self.settings.preferred_speed_unit;
        new_prof.dns = self.settings.default_dns.clone();
        new_prof.adblock = self.settings.default_adblock.clone();
        if matches!(
            proto,
            ProtocolMode::Vless | ProtocolMode::Trojan | ProtocolMode::Hysteria2 | ProtocolMode::Tuic
        ) {
            new_prof.v2ray.tls.enabled = true;
            new_prof.v2ray.tls.utls_fingerprint = "chrome".to_string();
        }
        self.sync_editor_buffers_from(&new_prof);
        self.editor_opened_at = Instant::now();
        self.editor_proto = Some(new_prof.protocol);
        self.editor_proto_changed_at = Instant::now() - Duration::from_secs(1);
        self.editor_file_pick_rx = None;
        self.editor_file_pick_raw_json = false;
        self.editing = Some((String::new(), new_prof));
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let (hovered_count, dropped) = ctx.input(|i| {
            (i.raw.hovered_files.len(), i.raw.dropped_files.clone())
        });

        if hovered_count > 0 {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Tooltip,
                egui::Id::new("drop_files_overlay"),
            ));
            painter.rect_filled(screen, 0.0, egui::Color32::from_rgba_unmultiplied(6, 10, 16, 185));
            let box_rect = egui::Rect::from_center_size(screen.center(), egui::vec2(420.0, 96.0));
            painter.rect(
                box_rect,
                6.0,
                crate::theme::PANEL,
                egui::Stroke::new(1.5_f32, crate::theme::PRIMARY),
            );
            painter.text(
                box_rect.center() - egui::vec2(0.0, 10.0),
                egui::Align2::CENTER_CENTER,
                format!("DROP {} CONFIG FILE(S) TO IMPORT", hovered_count),
                crate::theme::mono_bold(12.0),
                crate::theme::TEXT,
            );
            painter.text(
                box_rect.center() + egui::vec2(0.0, 14.0),
                egui::Align2::CENTER_CENTER,
                "Supports sing-box / Xray .json, WireGuard .conf, backup .json & link .txt",
                crate::theme::sans(11.0),
                crate::theme::MUTED,
            );
        }

        if dropped.is_empty() {
            return;
        }

        let paths: Vec<PathBuf> = dropped.into_iter().filter_map(|f| f.path).collect();
        if paths.is_empty() {
            return;
        }

        // If the Profile Editor is open and a single config file was dropped directly on it, load into editor.
        if paths.len() == 1 && self.quick_import_modal.is_none() && self.editing.is_some() {
            if let Some((orig, mut prof)) = self.editing.take() {
                let raw_mode = prof.protocol == ProtocolMode::XrayRaw;
                self.apply_config_file_to_profile(&paths[0], &mut prof, raw_mode);
                self.editing = Some((orig, prof));
                return;
            }
        }

        self.show_settings = false;
        self.load_files_into_quick_import(paths);
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.try_borrow_mut() {
            st.shutdown();
            st.tray = None;
        }
        win_host::destroy_message_window();
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let Ok(mut st) = self.state.try_borrow_mut() else {
            return;
        };
        st.update_ui(ctx);
    }
}

impl AppState {
    fn update_ui(&mut self, ctx: &egui::Context) {
        self.frames_seen = self.frames_seen.saturating_add(1);
        self.pump_tray(ctx);
        if self.pending_exit {
            drop(self.tray.take());
            win_host::destroy_message_window();
            win_host::release_single_instance_guard();
            std::process::exit(0);
        }
        self.keyboard(ctx);
        if self.autoconnect {
            self.maybe_autoconnect();
        }
        self.pump(ctx);
        self.sync_tray();
        self.handle_close(ctx);
        if self.frames_seen > 5 && !self.start_minimized_pending {
            self.capture_window_geometry(ctx);
        }

        // Main Chrome & Workspace
        self.header(ctx);
        self.footer(ctx);
        self.rail(ctx);
        self.content(ctx);

        // Secondary Centered Modals
        self.settings_window(ctx);
        self.editor_window(ctx);
        self.delete_confirmation_modal(ctx);
        self.select_app_window(ctx);
        self.quick_import_window(ctx);
        self.tls_warning_modal(ctx);
        self.app_config_window(ctx);
        self.adblock_log_window(ctx);

        self.handle_dropped_files(ctx);
        self.render_toast(ctx);

        if self.start_minimized_pending {
            if self.tray.is_none() {
                self.start_minimized_pending = false;
            } else if self.frames_seen == 1 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                win_host::post_hide_startup_message();
            } else {
                self.start_minimized_pending = false;
                win_host::hide_main_window_hwnd(self.main_hwnd, ctx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::theme::mono_bold;
    use eframe::egui;

    #[test]
    fn bold_font_asset_is_embedded_and_non_empty() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let font = mono_bold(11.5);
        assert_eq!(font.family, egui::FontFamily::Name("jbm-bold".into()));
    }
}
