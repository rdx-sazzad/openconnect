use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use eframe::egui::{self, Align, Color32, Frame, Layout, Margin, RichText, Sense, Stroke, Vec2};

use crate::app::{AppState, Conn, Tab};
use crate::policy::{self, AdblockLevel, DefaultRoute, DnsMode, SplitMode};
use crate::profiles::ProtocolMode;
use crate::store::RoutingMode;
use crate::theme::*;
use crate::ui::{arrow, fmt_bytes, sparkline, stat_block};
use crate::widgets::{self, Btn};

impl AppState {
    pub(crate) fn overview(&mut self, ui: &mut egui::Ui) {
        let profile = self.profile().cloned().unwrap_or_default();
        let slot_conn = self.orchestrator.slot_conn(&self.selected);
        let slot_info = self.orchestrator.slots.get(&self.selected).map(|s| {
            (
                s.assigned_ip.clone(),
                s.assigned_dns.clone(),
                s.last_error.clone(),
                s.profile.default_bandwidth.clone(),
                s.latency_ms,
            )
        });
        let fallback_err = if self.orchestrator.slots.is_empty() {
            self.orchestrator.last_error.clone()
        } else {
            None
        };
        let (assigned_ip, assigned_dns, slot_err, active_bw, live_latency) = slot_info.unwrap_or((
            None,
            None,
            fallback_err,
            profile.default_bandwidth.clone(),
            None,
        ));
        let mut pending_app_action: Option<widgets::AppTableAction> = None;
        let mut pending_open_select_app = false;
        let mut pending_default_route: Option<DefaultRoute> = None;
        let mut pending_toggle_adblock_pause = false;

        Frame::none()
            .fill(PANEL)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(4.0)
            .inner_margin(Margin::same(14.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    widgets::section_label(ui, "connection");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let ab_on = profile.adblock.enabled
                            && profile.adblock.level != AdblockLevel::Off;
                        let ab_paused = self.orchestrator.adblock.is_paused();
                        if ab_on {
                            if ab_paused {
                                widgets::badge_pill(ui, "ADBLOCK PAUSED", WARN);
                            } else {
                                widgets::badge_pill(ui, "ADBLOCK", OK);
                            }
                        }
                        if profile.dns.mode != DnsMode::Auto {
                            if ab_on {
                                ui.add_space(4.0);
                            }
                            widgets::badge_pill(ui, profile.dns.mode.short_label(), RX);
                        }
                        if profile.split_tunnel.mode != SplitMode::AllVpn {
                            if ab_on || profile.dns.mode != DnsMode::Auto {
                                ui.add_space(4.0);
                            }
                            widgets::badge_pill(
                                ui,
                                match profile.split_tunnel.mode {
                                    SplitMode::BypassSelected => "SPLIT:BYPASS",
                                    SplitMode::OnlySelected => "SPLIT:INCLUDE",
                                    SplitMode::AllVpn => "SPLIT",
                                },
                                RX,
                            );
                        }
                        if let Some(ms) = live_latency {
                            ui.add_space(4.0);
                            let col = if ms < 120 {
                                OK
                            } else if ms < 300 {
                                WARN
                            } else {
                                DANGER
                            };
                            widgets::badge_pill(ui, &format!("{ms} MS"), col);
                        }
                    });
                });

                let p_dt = self.profile_changed_at.elapsed().as_secs_f32();
                let prof_t = if p_dt < 0.13 && !self.reduce_motion {
                    ui.ctx().request_repaint();
                    ease_out_cubic(p_dt / 0.13)
                } else {
                    1.0
                };
                ui.scope(|ui| {
                    ui.multiply_opacity(prof_t);
                    ui.add_space(6.0);
                    let display_host = if profile.protocol == ProtocolMode::XrayRaw
                        && profile.server.trim().is_empty()
                    {
                        "Custom Xray JSON Outbound"
                    } else if profile.server.trim().is_empty() {
                        "(no server configured)"
                    } else {
                        profile.server.as_str()
                    };
                    ui.label(
                        RichText::new(display_host)
                            .font(mono(13.0))
                            .color(TEXT),
                    );

                    let mode_lc = self.routing_mode.label().to_lowercase();
                    let mut subtitle = match profile.protocol {
                        ProtocolMode::OpenConnect => {
                            format!(
                                "{} · {} mode · {}",
                                self.selected,
                                mode_lc,
                                if profile.no_dtls { "cstp/tcp" } else { "dtls/udp" }
                            )
                        }
                        ProtocolMode::WireGuard => {
                            format!(
                                "{} · wireguard · {} · :{}",
                                self.selected, mode_lc, profile.effective_port()
                            )
                        }
                        ProtocolMode::Vless => {
                            let sec = if profile.v2ray.tls.reality_enabled {
                                "reality"
                            } else if profile.v2ray.tls.enabled {
                                "tls"
                            } else {
                                "none"
                            };
                            let tr = profile.v2ray.transport.kind.label().to_lowercase();
                            format!(
                                "{} · vless · {} · :{} · {} / {}",
                                self.selected, mode_lc, profile.effective_port(), sec, tr
                            )
                        }
                        ProtocolMode::Vmess => {
                            let tr = profile.v2ray.transport.kind.label().to_lowercase();
                            format!(
                                "{} · vmess · {} · :{} · {}",
                                self.selected, mode_lc, profile.effective_port(), tr
                            )
                        }
                        ProtocolMode::Trojan => {
                            let tr = profile.v2ray.transport.kind.label().to_lowercase();
                            format!(
                                "{} · trojan · {} · :{} · {}",
                                self.selected, mode_lc, profile.effective_port(), tr
                            )
                        }
                        ProtocolMode::Hysteria2 => {
                            format!(
                                "{} · hysteria2 · {} · :{}",
                                self.selected, mode_lc, profile.effective_port()
                            )
                        }
                        ProtocolMode::Tuic => {
                            format!(
                                "{} · tuic v5 · {} · :{} · {}",
                                self.selected,
                                mode_lc,
                                profile.effective_port(),
                                profile.v2ray.tuic_congestion
                            )
                        }
                        ProtocolMode::XrayRaw => {
                            format!("{} · xray-core raw · {}", self.selected, mode_lc)
                        }
                        ProtocolMode::Shadowsocks => {
                            format!(
                                "{} · shadowsocks · {} · :{} · {}",
                                self.selected, mode_lc, profile.effective_port(), profile.ss_cipher
                            )
                        }
                        ProtocolMode::Socks5 => {
                            format!(
                                "{} · socks5 · {} · :{}",
                                self.selected, mode_lc, profile.effective_port()
                            )
                        }
                        ProtocolMode::Socks4 => {
                            format!(
                                "{} · socks4 · {} · :{}",
                                self.selected, mode_lc, profile.effective_port()
                            )
                        }
                        ProtocolMode::Http => {
                            format!(
                                "{} · http proxy · {} · :{}",
                                self.selected, mode_lc, profile.effective_port()
                            )
                        }
                    };
                    if let Some(ip) = &assigned_ip {
                        subtitle.push_str(&format!(" · {ip}"));
                    }
                    ui.label(RichText::new(subtitle).font(sans(12.0)).color(MUTED));

                    if profile.dns.mode != DnsMode::Auto && profile.dns.mode != DnsMode::System {
                        let rd = profile.resolved_dns();
                        ui.label(
                            RichText::new(format!(
                                "DNS: {} ({})",
                                rd.primary_ip,
                                rd.protocol.label()
                            ))
                            .font(mono(10.0))
                            .color(DIM),
                        );
                    } else if let Some(dns) = &assigned_dns {
                        ui.label(RichText::new(format!("DNS: {dns}")).font(mono(10.0)).color(DIM));
                    }
                });

                if slot_conn == Conn::Error {
                    let err_msg = slot_err
                        .as_deref()
                        .unwrap_or("Connection failed. Check credentials or server status.");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Error: {err_msg}"))
                            .font(mono(11.0))
                            .color(DANGER),
                    );
                }

                let needs_admin = profile.protocol == ProtocolMode::OpenConnect
                    || self.routing_mode != RoutingMode::System;
                if !self.admin && needs_admin {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("ADMIN REQUIRED").font(mono(9.0)).color(WARN));
                        ui.label(
                            RichText::new("TUN / OpenConnect needs administrator privileges.")
                                .font(sans(11.0))
                                .color(MUTED),
                        );
                        if widgets::key(ui, "restart elevated", Btn::Ghost).clicked() {
                            self.elevate(ui.ctx(), false);
                        }
                    });
                }

                // Action row placed ABOVE meters and live application table so traffic never pushes buttons down
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    let (label, kind) = match slot_conn {
                        Conn::Disconnected => ("CONNECT", Btn::Primary),
                        Conn::Connecting | Conn::Authenticating | Conn::Establishing => {
                            ("CANCEL", Btn::Secondary)
                        }
                        Conn::Connected => ("DISCONNECT", Btn::Danger),
                        Conn::Disconnecting => ("DISCONNECTING…", Btn::Secondary),
                        Conn::Error => ("RETRY", Btn::Primary),
                    };
                    if widgets::key_sized_enabled(
                        ui,
                        label,
                        kind,
                        140.0,
                        slot_conn != Conn::Disconnecting,
                    )
                    .clicked()
                    {
                        match slot_conn {
                            Conn::Connected
                            | Conn::Connecting
                            | Conn::Authenticating
                            | Conn::Establishing => {
                                let sel = self.selected.clone();
                                self.disconnect_profile_named(&sel);
                            }
                            Conn::Disconnecting => {}
                            _ => {
                                let sel = self.selected.clone();
                                self.connect_profile_named(ui.ctx(), sel, false);
                            }
                        }
                    }

                    if widgets::key_sized(ui, "EDIT PROFILE", Btn::Secondary, 132.0).clicked() {
                        let sel = self.selected.clone();
                        self.open_editor_for(&sel);
                    }

                    // 3-way routing sliding switch: SYSTEM | TUN | BOTH
                    if widgets::sliding_switch_routing(ui, &mut self.routing_mode) {
                        self.save_settings();
                        self.apply_live_profile_changes();
                    }

                    if slot_conn == Conn::Error {
                        if widgets::key(ui, "VIEW LOGS", Btn::Ghost).clicked() {
                            self.tab = Tab::Logs;
                            self.tab_changed_at = Instant::now();
                        }
                    }
                });

                // Quick Controls for DNS, Adblock & Speed Cap (always visible for pre-connect & live edits)
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
                {
                    let mut live_prof = profile.clone();
                    let mut dns_changed = false;
                    let mut ab_toggled = false;
                    let (blocked_count, _, _, _) = self.orchestrator.adblock.stats();
                    let pause_rem = self.orchestrator.adblock.paused_remaining();

                    ui.horizontal_wrapped(|ui| {
                        widgets::section_label(ui, "DNS");
                        let dns_items: Vec<(DnsMode, String, Color32)> = DnsMode::ALL
                            .iter()
                            .copied()
                            .map(|m| {
                                (
                                    m,
                                    m.label().to_string(),
                                    if m == DnsMode::Auto { PRIMARY } else { RX },
                                )
                            })
                            .collect();
                        if let Some(picked_dns) = widgets::themed_dropdown(
                            ui,
                            "session_dns_dd",
                            live_prof.dns.mode.label(),
                            208.0,
                            30.0,
                            if live_prof.dns.mode == DnsMode::Auto {
                                BORDER_STRONG
                            } else {
                                RX
                            },
                            &dns_items,
                            &live_prof.dns.mode,
                        ) {
                            if picked_dns != live_prof.dns.mode {
                                live_prof.dns.mode = picked_dns;
                                dns_changed = true;
                            }
                        }

                        ui.add_space(10.0);
                        widgets::section_label(ui, "ADBLOCK");
                        let mut ab_on = live_prof.adblock.enabled
                            && live_prof.adblock.level != AdblockLevel::Off;
                        let ab_opts = [(false, "OFF", MUTED), (true, "ON", OK)];
                        if widgets::sliding_segmented(
                            ui,
                            "session_adblock_slider",
                            &ab_opts,
                            &mut ab_on,
                            30.0,
                            10.0,
                            false,
                        ) {
                            live_prof.adblock.enabled = ab_on;
                            if live_prof.adblock.enabled
                                && live_prof.adblock.level == AdblockLevel::Off
                            {
                                live_prof.adblock.level = AdblockLevel::Standard;
                            }
                            ab_toggled = true;
                        }

                        if widgets::key(
                            ui,
                            &format!("BLOCKED ({blocked_count})"),
                            Btn::Secondary,
                        )
                        .clicked()
                        {
                            self.show_adblock_log = true;
                        }

                        if ab_on {
                            let pause_lbl = if let Some(rem) = pause_rem {
                                let s = rem.as_secs();
                                format!("RESUME ({}:{:02})", s / 60, s % 60)
                            } else {
                                "PAUSE 5M".to_string()
                            };
                            if widgets::key(
                                ui,
                                &pause_lbl,
                                if pause_rem.is_some() {
                                    Btn::Secondary
                                } else {
                                    Btn::Ghost
                                },
                            )
                            .on_hover_text("Temporarily bypass adblock for 5 minutes")
                            .clicked()
                            {
                                pending_toggle_adblock_pause = true;
                            }
                        }
                    });

                    ui.add_space(6.0);
                    let bw_prev = live_prof.default_bandwidth.clone();
                    let mut apply_bw_now = false;
                    ui.horizontal_wrapped(|ui| {
                        widgets::section_label(ui, "SPEED CAP");
                        let bw_outcome = widgets::bandwidth_editor_ex(
                            ui,
                            &mut live_prof.default_bandwidth,
                            "session_bw_cap",
                            true,
                        );
                        // Don't fire live router rebuild mid-keystroke when typing the first digit
                        // auto-flips `enabled` from false -> true; wait for Enter or `APPLY CAP`.
                        let rate_edited = live_prof.default_bandwidth.down_bytes_per_sec
                            != bw_prev.down_bytes_per_sec
                            || live_prof.default_bandwidth.up_bytes_per_sec
                                != bw_prev.up_bytes_per_sec;
                        let toggle_changed = (live_prof.default_bandwidth.enabled != bw_prev.enabled
                            && !rate_edited)
                            || live_prof.default_bandwidth.paused != bw_prev.paused
                            || live_prof.default_bandwidth.display_unit != bw_prev.display_unit;
                        let dirty_rates = live_prof.default_bandwidth != active_bw;
                        if toggle_changed || bw_outcome.submitted {
                            apply_bw_now = true;
                        }
                        if dirty_rates
                            && widgets::key(ui, "APPLY CAP", Btn::Secondary).clicked()
                        {
                            apply_bw_now = true;
                        }
                    });

                    if dns_changed || ab_toggled {
                        let sel = self.selected.clone();
                        self.profiles.map.insert(sel.clone(), live_prof);
                        self.profiles.save();
                        if slot_conn == Conn::Disconnected {
                            self.toast(if dns_changed {
                                "Saved DNS setting."
                            } else {
                                "Saved Adblock filter."
                            });
                        } else {
                            self.apply_live_profile_changes();
                            if self.orchestrator.has_router_bridge(&sel) {
                                self.toast(if dns_changed {
                                    "Updated live DNS settings."
                                } else {
                                    "Updated live Adblock filter."
                                });
                            } else {
                                self.toast("Saved — reconnect required (router bridge inactive).");
                            }
                        }
                    } else if apply_bw_now {
                        let sel = self.selected.clone();
                        self.profiles.map.insert(sel.clone(), live_prof.clone());
                        self.profiles.save();
                        if slot_conn == Conn::Disconnected {
                            self.toast("Saved speed cap.");
                        } else {
                            let rt = crate::orchestrator::RouterRuntimeSettings::from_settings(
                                &self.settings,
                                self.routing_mode,
                            );
                            let logs = self
                                .orchestrator
                                .hot_update_bandwidth(&sel, &live_prof, rt);
                            self.push_orch_logs(logs);
                            if self.orchestrator.has_router_bridge(&sel) {
                                self.toast("Applied live speed cap.");
                            } else {
                                self.toast("Saved — reconnect required (router bridge inactive).");
                            }
                        }
                    } else if live_prof.default_bandwidth != bw_prev {
                        let sel = self.selected.clone();
                        self.profiles.map.insert(sel, live_prof);
                        if slot_conn == Conn::Disconnected {
                            self.profiles.save();
                        }
                    }
                }

                let (speed_tx, speed_rx) = self.orchestrator.total_speeds();
                let (session_tx, session_rx) = self.orchestrator.total_session_bytes();
                let show_meters = self.orchestrator.has_connected_or_working()
                    || (session_rx + session_tx > 0);
                let speed_unit = self.settings.preferred_speed_unit;

                if show_meters {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        widgets::section_label(ui, "live throughput");
                    });
                    ui.add_space(4.0);

                    self.metric_row(ui, false, speed_rx, &self.orchestrator.spark_rx, RX);
                    ui.add_space(4.0);
                    self.metric_row(ui, true, speed_tx, &self.orchestrator.spark_tx, TX);

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    let (peak_v, peak_u) =
                        policy::format_throughput(self.orchestrator.peak_rx, speed_unit);
                    let peak_str = format!("{peak_v} {peak_u}");
                    ui.horizontal_wrapped(|ui| {
                        stat_block(ui, "SESSION DOWN", &fmt_bytes(session_rx), RX);
                        ui.add_space(24.0);
                        stat_block(ui, "SESSION UP", &fmt_bytes(session_tx), TX);
                        ui.add_space(24.0);
                        stat_block(ui, "PEAK DOWN", &peak_str, RX);
                        ui.add_space(24.0);
                        stat_block(ui, "TODAY", &fmt_bytes(self.today_total()), MUTED);
                    });
                }

                let has_session_added = !self
                    .session_added_apps
                    .get(&self.selected)
                    .map_or(true, |v| v.is_empty());
                let has_unified_rules = self.orchestrator.multi_profile_mode
                    && !self.settings.routing_policy.app_rules.is_empty();
                let show_live_apps = !self.orchestrator.session_app_traffic.is_empty()
                    || (self.orchestrator.multi_profile_mode
                        && (has_session_added
                            || has_unified_rules
                            || slot_conn != Conn::Disconnected
                            || self.orchestrator.has_connected_or_working()));

                if show_live_apps {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    let mut seen: HashSet<String> = HashSet::new();
                    let mut session_rows: Vec<(String, u64, u64)> = Vec::new();
                    // 1. Pinned apps added in this session
                    if let Some(added) = self.session_added_apps.get(&self.selected) {
                        for exe in added {
                            let key = policy::normalize_app_key(exe);
                            if key.is_empty()
                                || policy::is_internal_vpn_process(&key)
                                || !seen.insert(key.clone())
                            {
                                continue;
                            }
                            let (tx, rx) = self
                                .orchestrator
                                .session_app_traffic
                                .iter()
                                .filter(|(k, _)| policy::normalize_app_key(k) == key)
                                .fold((0u64, 0u64), |acc, (_, (t, r))| (acc.0 + *t, acc.1 + *r));
                            session_rows.push((key, tx, rx));
                        }
                    }
                    // 2. Apps with explicit unified multi-mode rules (always visible in Multi-Mode!)
                    if self.orchestrator.multi_profile_mode {
                        for (exe, pol) in &self.settings.routing_policy.app_rules {
                            if pol.is_noop() {
                                continue;
                            }
                            let key = policy::normalize_app_key(exe);
                            if key.is_empty()
                                || policy::is_internal_vpn_process(&key)
                                || !seen.insert(key.clone())
                            {
                                continue;
                            }
                            let (tx, rx) = self
                                .orchestrator
                                .session_app_traffic
                                .iter()
                                .filter(|(k, _)| policy::normalize_app_key(k) == key)
                                .fold((0u64, 0u64), |acc, (_, (t, r))| (acc.0 + *t, acc.1 + *r));
                            session_rows.push((key, tx, rx));
                        }
                    }
                    // 3. Remaining live apps ordered by traffic
                    let mut remaining: Vec<(String, u64, u64)> = self
                        .orchestrator
                        .session_app_traffic
                        .iter()
                        .filter(|(k, _)| {
                            !policy::is_internal_vpn_process(k)
                                && !seen.contains(&policy::normalize_app_key(k))
                        })
                        .map(|(k, (tx, rx))| (k.clone(), *tx, *rx))
                        .collect();
                    remaining.sort_by_key(|a| std::cmp::Reverse(a.1 + a.2));
                    session_rows.extend(remaining);

                    let eff_primary = self.orchestrator.effective_primary();

                    ui.horizontal_wrapped(|ui| {
                        widgets::section_label(ui, "live applications (this session)");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.orchestrator.multi_profile_mode {
                                if widgets::key(ui, "+ ADD APP", Btn::Secondary).clicked() {
                                    pending_open_select_app = true;
                                }
                                ui.add_space(6.0);

                                // Clean unified DEFAULT ROUTE dropdown with instant Clash API hot-switch!
                                let mut def_items: Vec<(DefaultRoute, String, Color32)> = Vec::new();
                                def_items.push((
                                    DefaultRoute::ActivePrimary,
                                    match &eff_primary {
                                        Some(p) => format!("AUTO ({p})"),
                                        None => "AUTO (ACTIVE)".to_string(),
                                    },
                                    PRIMARY,
                                ));
                                for name in self.profiles.map.keys() {
                                    let is_live = self.orchestrator.slot_conn(name) == Conn::Connected;
                                    let lbl = if is_live {
                                        format!("● {name}")
                                    } else {
                                        format!("○ {name}")
                                    };
                                    def_items.push((
                                        DefaultRoute::Profile(name.clone()),
                                        lbl,
                                        if is_live { OK } else { MUTED },
                                    ));
                                }
                                def_items.push((
                                    DefaultRoute::Direct,
                                    "DIRECT (Bypass All)".to_string(),
                                    WARN,
                                ));

                                let cur_def = &self.settings.routing_policy.default_route;
                                let def_label = cur_def.label(eff_primary.as_deref());
                                let def_accent = match cur_def {
                                    DefaultRoute::Direct => WARN,
                                    DefaultRoute::Profile(p)
                                        if self.orchestrator.slot_conn(p) == Conn::Connected =>
                                    {
                                        OK
                                    }
                                    _ => RX,
                                };
                                if let Some(picked) = widgets::themed_dropdown(
                                    ui,
                                    "multi_default_route_dd",
                                    &def_label,
                                    160.0,
                                    26.0,
                                    def_accent,
                                    &def_items,
                                    cur_def,
                                ) {
                                    if &picked != cur_def {
                                        pending_default_route = Some(picked);
                                    }
                                }
                                ui.add_space(4.0);
                                widgets::section_label(ui, "DEFAULT ROUTE");
                            } else {
                                ui.label(
                                    RichText::new(
                                        "Right-click app to configure routing / speed limit",
                                    )
                                    .font(mono(9.0))
                                    .color(DIM),
                                );
                            }
                        });
                    });
                    ui.add_space(6.0);

                    if self.orchestrator.multi_profile_mode {
                        let available_profiles: Vec<(String, bool)> = self
                            .profiles
                            .map
                            .keys()
                            .map(|n| (n.clone(), self.orchestrator.slot_conn(n) == Conn::Connected))
                            .collect();
                        let def_lbl = self
                            .settings
                            .routing_policy
                            .default_route
                            .label(eff_primary.as_deref());
                        if let Some(act) = widgets::app_traffic_table_routed(
                            ui,
                            &session_rows,
                            &def_lbl,
                            &available_profiles,
                            |exe| self.lookup_app_policy(exe),
                            |exe| self.settings.routing_policy.effective_target(exe),
                        ) {
                            pending_app_action = Some(act);
                        }
                    } else if let Some(act) =
                        widgets::app_traffic_table(ui, &session_rows, |exe| {
                            self.lookup_app_policy(exe)
                        })
                    {
                        pending_app_action = Some(act);
                    }
                }
            });

        let (session_tx, session_rx) = self.orchestrator.total_session_bytes();
        let show_charts =
            self.orchestrator.has_connected_or_working() || (session_rx + session_tx > 0);
        let speed_unit = self.settings.preferred_speed_unit;

        if show_charts {
            ui.add_space(12.0);

            Frame::none()
                .fill(PANEL)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(4.0)
                .inner_margin(Margin::same(16.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        widgets::section_label(ui, "traffic · last 5 minutes");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (pv, pu) =
                                policy::format_throughput(self.orchestrator.peak_rx, speed_unit);
                            ui.label(
                                RichText::new(format!("peak ↓ {pv} {pu}"))
                                    .font(mono(9.0))
                                    .color(DIM),
                            );
                        });
                    });
                    ui.add_space(8.0);
                    let rx: Vec<f32> = self.orchestrator.spark_rx.iter().copied().collect();
                    let tx: Vec<f32> = self.orchestrator.spark_tx.iter().copied().collect();
                    let max = rx.iter().chain(tx.iter()).fold(0.1f32, |a, b| a.max(*b));
                    let h = 64.0;
                    widgets::area_chart_unit(ui, "↓ DOWNLOAD", &rx, RX, max, h, speed_unit);
                    ui.add_space(6.0);
                    widgets::area_chart_unit(ui, "↑ UPLOAD", &tx, TX, max, h, speed_unit);
                });
        }

        if pending_toggle_adblock_pause {
            self.toggle_adblock_pause_5m();
        }
        if pending_open_select_app {
            self.open_select_app_modal();
        }
        if let Some(def) = pending_default_route {
            self.set_default_route(def);
        }
        if let Some(act) = pending_app_action {
            self.handle_app_table_action(act, ui.ctx());
        }
    }

    fn metric_row(
        &self,
        ui: &mut egui::Ui,
        up: bool,
        speed_mbps: f64,
        spark: &VecDeque<f32>,
        color: Color32,
    ) {
        let (val, unit_label) =
            policy::format_throughput(speed_mbps, self.settings.preferred_speed_unit);
        ui.horizontal(|ui| {
            arrow(ui, up, color);
            ui.add_space(4.0);
            ui.label(RichText::new(val).font(mono(34.0)).color(TEXT));
            ui.label(RichText::new(unit_label).font(mono(11.0)).color(MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(200.0, 44.0), Sense::hover());
                sparkline(ui, rect, spark, color);
            });
        });
    }
}
