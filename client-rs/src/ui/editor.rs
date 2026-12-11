use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, Layout, RichText, Vec2};

use crate::app::{AppState, EditorSubTab};
use crate::policy::{self, AdblockLevel, DnsMode, DnsProtocol, SplitMode};
use crate::profiles::{Profile, ProtocolMode};
use crate::theme::*;
use crate::v2ray::{CoreEnginePreference, TransportKind};
use crate::widgets::{self, Btn};

const GEO_PRESETS: [(&str, &str); 8] = [
    ("geoip-private", "Private LAN"),
    ("geosite-cn", "China Sites"),
    ("geoip-cn", "China IPs"),
    ("geosite-ir", "Iran Sites"),
    ("geoip-ir", "Iran IPs"),
    ("geosite-ru", "Russia Sites"),
    ("geoip-ru", "Russia IPs"),
    ("geosite-ads", "Ads & Trackers"),
];

const SS_CIPHERS: [&str; 8] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-256-gcm",
    "aes-128-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "none",
];

const UTLS_FPS: [&str; 7] = [
    "chrome", "firefox", "safari", "ios", "edge", "random", "",
];

fn missing_fields(name: &str, p: &Profile) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if name.trim().is_empty() {
        missing.push("Name");
    }
    match p.protocol {
        ProtocolMode::OpenConnect => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
        }
        ProtocolMode::WireGuard => {
            if p.server.trim().is_empty() {
                missing.push("Endpoint");
            }
            if p.wg_private_key.trim().is_empty() {
                missing.push("Private Key");
            }
            if p.wg_peer_public_key.trim().is_empty() {
                missing.push("Peer Public Key");
            }
        }
        ProtocolMode::Vless | ProtocolMode::Vmess => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
            if p.v2ray.uuid.trim().is_empty() {
                missing.push("UUID");
            }
        }
        ProtocolMode::Trojan | ProtocolMode::Hysteria2 => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
            if p.password.trim().is_empty() {
                missing.push("Password");
            }
        }
        ProtocolMode::Tuic => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
            if p.v2ray.uuid.trim().is_empty() {
                missing.push("UUID");
            }
        }
        ProtocolMode::Shadowsocks => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
            if p.password.trim().is_empty() {
                missing.push("Password");
            }
        }
        ProtocolMode::Socks5 | ProtocolMode::Socks4 | ProtocolMode::Http => {
            if p.server.trim().is_empty() {
                missing.push("Server");
            }
        }
        ProtocolMode::XrayRaw => {
            if p.v2ray.raw_json.trim().is_empty() {
                missing.push("Xray JSON");
            }
        }
    }
    missing
}

impl AppState {
    pub(crate) fn editor_window(&mut self, ctx: &egui::Context) {
        let Some((orig_name, mut prof)) = self.editing.take() else {
            return;
        };

        if let Some(rx) = self.editor_file_pick_rx.take() {
            match rx.try_recv() {
                Ok(Some(path)) => {
                    let raw_only = self.editor_file_pick_raw_json;
                    self.editor_file_pick_raw_json = false;
                    self.apply_config_file_to_profile(&path, &mut prof, raw_only);
                }
                Ok(None) => {
                    self.editor_file_pick_raw_json = false;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.editor_file_pick_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.editor_file_pick_raw_json = false;
                }
            }
        }

        let dt = self.editor_opened_at.elapsed().as_secs_f32();
        let t = if dt < 0.12 && !self.reduce_motion {
            ctx.request_repaint();
            ease_out_cubic(dt / 0.12)
        } else {
            1.0
        };

        widgets::modal_backdrop(ctx, "editor_modal_backdrop");

        let mut keep_open = true;
        let mut do_save = false;
        let mut do_delete = false;
        let mut do_update_lists = false;
        let mut do_paste_import = false;
        let mut do_load_file = false;
        let mut do_copy_link = false;
        let mut do_test_ping = false;
        let mut open_app_rule_cfg: Option<String> = None;

        let title = if self.is_new_profile {
            "New Profile"
        } else {
            "Edit Profile"
        };

        let max_h = (ctx.screen_rect().height() - 48.0).clamp(380.0, 650.0);
        let win_w = (ctx.screen_rect().width() - 48.0).clamp(520.0, 680.0);

        egui::Window::new(title)
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .fixed_size([win_w, max_h])
            .show(ctx, |ui| {
                ui.multiply_opacity(t);

                // Top Quick Import / Export / Ping strip
                ui.horizontal_wrapped(|ui| {
                    let picking_file = self.editor_file_pick_rx.is_some();
                    if widgets::key_compact(
                        ui,
                        if picking_file { "OPENING…" } else { "LOAD FILE…" },
                        Btn::Secondary,
                        0.0,
                        26.0,
                    )
                    .on_hover_text("Load a sing-box / Xray .json, WireGuard .conf, or link .txt file into this profile")
                    .clicked()
                        && !picking_file
                    {
                        do_load_file = true;
                    }
                    if widgets::key_compact(ui, "PASTE LINK / .CONF", Btn::Secondary, 0.0, 26.0)
                        .on_hover_text("Parse vless://, vmess://, trojan://, ss://, hy2://, tuic://, JSON, or WireGuard .conf from clipboard into this profile")
                        .clicked()
                    {
                        do_paste_import = true;
                    }
                    let shareable =
                        crate::v2ray::export_share_link(&self.editing_name, &prof).is_some();
                    if shareable
                        && widgets::key_compact(ui, "COPY LINK", Btn::Secondary, 0.0, 26.0)
                            .on_hover_text("Copy shareable URI to clipboard")
                            .clicked()
                    {
                        do_copy_link = true;
                    }
                    let ping_busy = self.editor_ping_rx.is_some();
                    if !prof.server.trim().is_empty()
                        && widgets::key_compact(
                            ui,
                            if ping_busy { "PINGING…" } else { "TEST PING" },
                            Btn::Secondary,
                            0.0,
                            26.0,
                        )
                        .clicked()
                        && !ping_busy
                    {
                        do_test_ping = true;
                    }
                    if let Some(ref res) = self.editor_ping_ms {
                        match res {
                            Ok(ms) => {
                                let col = if *ms < 120 {
                                    OK
                                } else if *ms < 300 {
                                    WARN
                                } else {
                                    DANGER
                                };
                                widgets::badge_pill(ui, &format!("{ms} MS"), col);
                            }
                            Err(err) => {
                                widgets::badge_pill(ui, &err.to_uppercase(), DANGER);
                            }
                        }
                    }
                });

                ui.add_space(6.0);

                // Sub-tab bar
                let tab_opts: Vec<(EditorSubTab, &'static str, Color32)> = EditorSubTab::ALL
                    .iter()
                    .copied()
                    .map(|st| (st, st.label(), PRIMARY))
                    .collect();
                widgets::sliding_segmented(
                    ui,
                    "editor_subtabs",
                    &tab_opts,
                    &mut self.editor_tab,
                    28.0,
                    9.5,
                    true,
                );
                ui.add_space(8.0);

                let scroll_h = (max_h - 140.0).max(200.0);
                egui::ScrollArea::vertical()
                    .id_salt("editor_body_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.editor_tab {
                        EditorSubTab::General => {
                            self.editor_general_tab(ui, &mut prof);
                        }
                        EditorSubTab::Dns => {
                            self.editor_dns_tab(ui, &mut prof);
                        }
                        EditorSubTab::SplitTunnel => {
                            self.editor_split_tab(ui, &mut prof);
                        }
                        EditorSubTab::Adblock => {
                            self.editor_adblock_tab(ui, &mut prof, &mut do_update_lists);
                        }
                        EditorSubTab::AppRules => {
                            self.editor_app_rules_tab(ui, &mut prof, &mut open_app_rule_cfg);
                        }
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                // Sync numeric text buffers into profile before validation
                if let Ok(p) = self.editor_port_buf.trim().parse::<u16>() {
                    prof.port = p;
                } else if self.editor_port_buf.trim().is_empty() {
                    prof.port = 0;
                }
                if let Ok(m) = self.editor_wg_mtu_buf.trim().parse::<u16>() {
                    prof.wg_mtu = m;
                } else if self.editor_wg_mtu_buf.trim().is_empty() {
                    prof.wg_mtu = 1420;
                }
                if let Ok(a) = self.editor_alter_id_buf.trim().parse::<u16>() {
                    prof.v2ray.alter_id = a;
                } else if self.editor_alter_id_buf.trim().is_empty() {
                    prof.v2ray.alter_id = 0;
                }
                if let Ok(u) = self.editor_hy2_up_buf.trim().parse::<u32>() {
                    prof.v2ray.hy2_up_mbps = u;
                } else if self.editor_hy2_up_buf.trim().is_empty() {
                    prof.v2ray.hy2_up_mbps = 0;
                }
                if let Ok(d) = self.editor_hy2_down_buf.trim().parse::<u32>() {
                    prof.v2ray.hy2_down_mbps = d;
                } else if self.editor_hy2_down_buf.trim().is_empty() {
                    prof.v2ray.hy2_down_mbps = 0;
                }

                let missing = missing_fields(&self.editing_name, &prof);
                let can_save = missing.is_empty();

                ui.horizontal(|ui| {
                    if !self.is_new_profile && !orig_name.is_empty() {
                        if self.confirm_delete {
                            if widgets::key(ui, "CONFIRM DELETE", Btn::Danger).clicked() {
                                do_delete = true;
                            }
                            if widgets::key(ui, "KEEP", Btn::Ghost).clicked() {
                                self.confirm_delete = false;
                            }
                        } else if widgets::key(ui, "DELETE", Btn::Danger).clicked() {
                            self.confirm_delete = true;
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key_enabled(ui, "SAVE PROFILE", Btn::Primary, can_save)
                            .clicked()
                            && can_save
                        {
                            do_save = true;
                        }
                        if widgets::key(ui, "CANCEL", Btn::Secondary).clicked() {
                            keep_open = false;
                        }
                        if !missing.is_empty() {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!("Missing: {}", missing.join(", ")))
                                    .font(mono(9.5))
                                    .color(WARN),
                            );
                        }
                    });
                });
            });

        // Handle async & button side effects outside the Window closure
        if do_load_file {
            self.editor_file_pick_raw_json = prof.protocol == ProtocolMode::XrayRaw;
            self.editor_file_pick_rx =
                Some(crate::platform::spawn_pick_single_config_file_dialog(
                    "Load Profile Config (.json / .conf / .txt)",
                ));
        }
        if do_paste_import {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(text) = cb.get_text() {
                    let parsed = crate::v2ray::parse_import_bundle(&text);
                    if let Some((parsed_name, parsed_prof)) = parsed.into_iter().next() {
                        if self.editing_name.trim().is_empty() || self.is_new_profile {
                            self.editing_name = parsed_name;
                        }
                        prof = parsed_prof;
                        self.sync_editor_buffers_from(&prof);
                        self.toast("Populated profile fields from clipboard.");
                    } else {
                        self.toast("Clipboard does not contain a recognized VPN / V2Ray link or config.");
                    }
                }
            }
        }
        if do_copy_link {
            if let Some(link) = crate::v2ray::export_share_link(&self.editing_name, &prof) {
                ctx.copy_text(link);
                self.toast("Copied share link to clipboard.");
            }
        }
        if do_test_ping {
            let host = prof.server.clone();
            let port = prof.effective_port();
            let (tx, rx) = std::sync::mpsc::channel();
            self.editor_ping_rx = Some(rx);
            self.editor_ping_ms = None;
            std::thread::spawn(move || {
                let res =
                    crate::v2ray::test_tcp_latency(&host, port, Duration::from_millis(3000));
                let _ = tx.send(res);
            });
        }
        if do_update_lists {
            let custom = policy::parse_list_lines(&self.editor_ab_lists);
            self.start_update_blocklists(custom);
        }

        if do_delete {
            if self.orchestrator.slots.contains_key(&orig_name) {
                self.disconnect_profile_named(&orig_name);
            }
            if !self.profiles.remove(&orig_name) {
                self.toast("Cannot delete the last remaining profile.");
                self.confirm_delete = false;
                self.editing = Some((orig_name, prof));
                return;
            }
            self.profiles.save();
            self.store.archive_profile(&orig_name);
            self.settings.routing_policy.remove_profile(&orig_name);
            if self.orchestrator.primary_profile.as_deref() == Some(orig_name.as_str()) {
                self.orchestrator.primary_profile = None;
            }
            if self.settings.history_filter == policy::HistoryFilter::Profile(orig_name.clone()) {
                self.settings.history_filter = policy::HistoryFilter::AllProfiles;
            }
            if self.selected == orig_name {
                self.selected = self
                    .profiles
                    .map
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_default();
                if let Some(p) = self.profiles.map.get(&self.selected) {
                    self.active_mode = p.protocol;
                }
            }
            self.save_settings();
            self.editing = None;
            self.is_new_profile = false;
            self.confirm_delete = false;
            self.editor_file_pick_rx = None;
            self.toast(format!("Deleted profile '{orig_name}'."));
            return;
        }

        if do_save {
            // Flush multiline buffers into profile
            prof.group = prof
                .group
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(str::to_string);
            prof.split_tunnel.domains = policy::parse_list_lines(&self.editor_split_domains);
            prof.split_tunnel.cidrs = policy::parse_list_lines(&self.editor_split_cidrs);
            prof.adblock.custom_lists = policy::parse_list_lines(&self.editor_ab_lists);
            prof.adblock.allowlist = policy::parse_list_lines(&self.editor_ab_allow);
            prof.adblock.denylist = policy::parse_list_lines(&self.editor_ab_deny);
            if prof.port == 0 {
                prof.port = prof.protocol.default_port();
            }

            let raw_name = self.editing_name.trim().to_string();
            let renamed = !self.is_new_profile && !orig_name.is_empty() && orig_name != raw_name;
            let new_name = if (self.is_new_profile || renamed) && self.profiles.map.contains_key(&raw_name) {
                self.profiles.unique_name(&raw_name)
            } else {
                raw_name
            };
            if renamed {
                if self.orchestrator.slots.contains_key(&orig_name) {
                    self.disconnect_profile_named(&orig_name);
                }
                self.profiles.map.remove(&orig_name);
                self.store.rename_profile(&orig_name, &new_name);
                self.settings
                    .routing_policy
                    .rename_profile(&orig_name, &new_name);
                if self.orchestrator.primary_profile.as_deref() == Some(orig_name.as_str()) {
                    self.orchestrator.primary_profile = Some(new_name.clone());
                }
                if self.settings.history_filter == policy::HistoryFilter::Profile(orig_name.clone()) {
                    self.settings.history_filter = policy::HistoryFilter::Profile(new_name.clone());
                }
            }
            if prof.auto_connect && !self.orchestrator.multi_profile_mode {
                self.profiles.clear_auto_connect_except(&new_name);
            }
            if prof.id.trim().is_empty() {
                prof.id = crate::v2ray::generate_short_id("prof");
            }
            self.profiles.map.insert(new_name.clone(), prof.clone());
            self.profiles.save();

            self.selected = new_name.clone();
            self.active_mode = prof.protocol;
            self.save_settings();
            self.apply_live_profile_changes();

            self.editing = None;
            self.is_new_profile = false;
            self.confirm_delete = false;
            self.editor_file_pick_rx = None;
            self.toast(format!("Saved profile '{new_name}'."));
            return;
        }

        if !keep_open {
            if self.is_new_profile {
                if let Some(p) = self.profiles.map.get(&self.selected) {
                    self.active_mode = p.protocol;
                }
            }
            self.editing = None;
            self.is_new_profile = false;
            self.confirm_delete = false;
            self.editor_file_pick_rx = None;
            return;
        }

        // Re-store editing state if kept open
        self.editing = Some((orig_name, prof));
        if let Some(exe) = open_app_rule_cfg {
            self.open_app_config_modal(&exe, false);
        }
    }

    fn editor_general_tab(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        // Profile Name & Group row
        let half_w = ((ui.available_width() - 12.0) * 0.5).max(160.0);
        let mut group_buf = prof.group.clone().unwrap_or_default();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "PROFILE NAME");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editing_name)
                        .hint_text("e.g. Tokyo Reality / Work VPN")
                        .desired_width(half_w)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "GROUP (OPTIONAL)");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut group_buf)
                            .hint_text("e.g. Work / Asia / Personal")
                            .desired_width(half_w - 6.0)
                            .font(mono(11.0)),
                    )
                    .changed()
                {
                    prof.group = if group_buf.is_empty() {
                        None
                    } else {
                        Some(group_buf)
                    };
                }
            });
        });

        ui.add_space(8.0);
        widgets::section_label(ui, "PROTOCOL");
        ui.add_space(4.0);
        if widgets::protocol_picker(ui, &mut prof.protocol) {
            prof.port = prof.protocol.default_port();
            self.editor_port_buf = prof.port.to_string();
            if matches!(
                prof.protocol,
                ProtocolMode::Vless | ProtocolMode::Trojan | ProtocolMode::Hysteria2 | ProtocolMode::Tuic
            ) && !prof.v2ray.tls.enabled
            {
                prof.v2ray.tls.enabled = true;
                if prof.v2ray.tls.utls_fingerprint.is_empty() {
                    prof.v2ray.tls.utls_fingerprint = "chrome".to_string();
                }
            }
            self.editor_proto = Some(prof.protocol);
            self.editor_proto_changed_at = Instant::now();
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);

        // Protocol-specific fields
        match prof.protocol {
            ProtocolMode::OpenConnect => {
                self.editor_openconnect_fields(ui, prof);
            }
            ProtocolMode::WireGuard => {
                self.editor_wireguard_fields(ui, prof);
            }
            ProtocolMode::Vless => {
                self.editor_vless_fields(ui, prof);
            }
            ProtocolMode::Vmess => {
                self.editor_vmess_fields(ui, prof);
            }
            ProtocolMode::Trojan => {
                self.editor_trojan_fields(ui, prof);
            }
            ProtocolMode::Hysteria2 => {
                self.editor_hysteria2_fields(ui, prof);
            }
            ProtocolMode::Tuic => {
                self.editor_tuic_fields(ui, prof);
            }
            ProtocolMode::XrayRaw => {
                self.editor_xray_raw_fields(ui, prof);
            }
            ProtocolMode::Shadowsocks => {
                self.editor_shadowsocks_fields(ui, prof);
            }
            ProtocolMode::Socks5 | ProtocolMode::Socks4 | ProtocolMode::Http => {
                self.editor_proxy_fields(ui, prof);
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        widgets::checkbox(ui, &mut prof.auto_connect, "Auto-connect on application launch");

        ui.add_space(8.0);
        widgets::section_label(ui, "DEFAULT PROFILE SPEED CAP");
        ui.add_space(4.0);
        widgets::bandwidth_editor(ui, &mut prof.default_bandwidth, "editor_prof_bw", false);
    }

    fn server_port_row(&mut self, ui: &mut egui::Ui, prof: &mut Profile, host_hint: &str) {
        let port_w = 88.0;
        let host_w = (ui.available_width() - port_w - 14.0).max(180.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "SERVER HOST / IP");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.server)
                        .hint_text(host_hint)
                        .desired_width(host_w)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(8.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "PORT");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editor_port_buf)
                        .hint_text(prof.protocol.default_port().to_string())
                        .desired_width(port_w)
                        .font(mono(11.0)),
                );
            });
        });
    }

    fn editor_openconnect_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        let w = ui.available_width();
        widgets::section_label(ui, "VPN SERVER (HOST[:PORT])");
        ui.add(
            egui::TextEdit::singleline(&mut prof.server)
                .hint_text("vpn.company.com:443")
                .desired_width(w)
                .font(mono(11.0)),
        );
        ui.add_space(6.0);
        let half = ((w - 10.0) * 0.5).max(140.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "USERNAME");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.user)
                        .desired_width(half)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(8.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "PASSWORD");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut prof.password)
                            .password(!self.show_password)
                            .desired_width((half - 54.0).max(100.0))
                            .font(mono(11.0)),
                    );
                    if widgets::key_compact(
                        ui,
                        if self.show_password { "HIDE" } else { "SHOW" },
                        Btn::Ghost,
                        46.0,
                        24.0,
                    )
                    .clicked()
                    {
                        self.show_password = !self.show_password;
                    }
                });
            });
        });
        ui.add_space(8.0);
        widgets::checkbox(ui, &mut prof.no_dtls, "Disable DTLS (force TCP / CSTP)");
        widgets::checkbox(
            ui,
            &mut prof.no_cert_check,
            "Skip TLS certificate verification (insecure)",
        );
    }

    fn editor_wireguard_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        ui.horizontal(|ui| {
            let picking = self.editor_file_pick_rx.is_some();
            if widgets::key_compact(
                ui,
                if picking { "OPENING…" } else { "IMPORT .CONF FILE…" },
                Btn::Secondary,
                0.0,
                24.0,
            )
            .on_hover_text("Select a WireGuard .conf file to fill all fields automatically")
            .clicked()
                && !picking
            {
                self.editor_file_pick_raw_json = false;
                self.editor_file_pick_rx = Some(
                    crate::platform::spawn_pick_single_config_file_dialog("Import WireGuard .conf"),
                );
            }
        });
        ui.add_space(6.0);
        self.server_port_row(ui, prof, "wg.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "INTERFACE LOCAL ADDRESS (CIDR)");
        ui.add(
            egui::TextEdit::singleline(&mut prof.wg_address)
                .hint_text("10.0.0.2/32, fd00::2/128")
                .desired_width(w)
                .font(mono(11.0)),
        );
        ui.add_space(6.0);
        widgets::section_label(ui, "PRIVATE KEY");
        ui.add(
            egui::TextEdit::singleline(&mut prof.wg_private_key)
                .password(!self.show_password)
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        widgets::section_label(ui, "PEER PUBLIC KEY");
        ui.add(
            egui::TextEdit::singleline(&mut prof.wg_peer_public_key)
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        widgets::section_label(ui, "PRESHARED KEY (OPTIONAL)");
        ui.add(
            egui::TextEdit::singleline(&mut prof.wg_preshared_key)
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "MTU");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editor_wg_mtu_buf)
                        .hint_text("1420")
                        .desired_width(90.0)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "WG DNS");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.wg_dns)
                        .hint_text("1.1.1.1")
                        .desired_width(140.0)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "ALLOWED IPS");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.wg_allowed_ips)
                        .hint_text("0.0.0.0/0")
                        .desired_width(160.0)
                        .font(mono(11.0)),
                );
            });
        });
    }

    fn editor_vless_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "vless.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "UUID");
        ui.add(
            egui::TextEdit::singleline(&mut prof.v2ray.uuid)
                .hint_text("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "FLOW");
                let flow_items = vec![
                    ("".to_string(), "None".to_string(), MUTED),
                    (
                        "xtls-rprx-vision".to_string(),
                        "xtls-rprx-vision".to_string(),
                        RX,
                    ),
                ];
                let lbl = if prof.v2ray.flow.is_empty() {
                    "None"
                } else {
                    prof.v2ray.flow.as_str()
                };
                if let Some(picked) = widgets::themed_dropdown(
                    ui,
                    "vless_flow_dd",
                    lbl,
                    180.0,
                    28.0,
                    RX,
                    &flow_items,
                    &prof.v2ray.flow,
                ) {
                    prof.v2ray.flow = picked;
                }
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "PACKET ENCODING");
                let enc_items = vec![
                    ("xudp".to_string(), "xudp (recommended)".to_string(), OK),
                    ("packetaddr".to_string(), "packetaddr".to_string(), RX),
                    ("".to_string(), "default".to_string(), MUTED),
                ];
                let lbl = if prof.v2ray.packet_encoding.is_empty() {
                    "default"
                } else {
                    prof.v2ray.packet_encoding.as_str()
                };
                if let Some(picked) = widgets::themed_dropdown(
                    ui,
                    "vless_enc_dd",
                    lbl,
                    170.0,
                    28.0,
                    BORDER_STRONG,
                    &enc_items,
                    &prof.v2ray.packet_encoding,
                ) {
                    prof.v2ray.packet_encoding = picked;
                }
            });
        });

        ui.add_space(8.0);
        self.editor_v2ray_tls_section(ui, prof, true);
        ui.add_space(6.0);
        self.editor_v2ray_transport_section(ui, prof);
        ui.add_space(6.0);
        self.editor_v2ray_mux_core_section(ui, prof);
    }

    fn editor_vmess_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "vmess.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "UUID");
        ui.add(
            egui::TextEdit::singleline(&mut prof.v2ray.uuid)
                .hint_text("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "SECURITY");
                let sec_items = vec![
                    ("auto".to_string(), "auto".to_string(), OK),
                    ("aes-128-gcm".to_string(), "aes-128-gcm".to_string(), RX),
                    (
                        "chacha20-poly1305".to_string(),
                        "chacha20-poly1305".to_string(),
                        RX,
                    ),
                    ("none".to_string(), "none".to_string(), WARN),
                    ("zero".to_string(), "zero".to_string(), MUTED),
                ];
                if let Some(picked) = widgets::themed_dropdown(
                    ui,
                    "vmess_sec_dd",
                    &prof.v2ray.security,
                    170.0,
                    28.0,
                    RX,
                    &sec_items,
                    &prof.v2ray.security,
                ) {
                    prof.v2ray.security = picked;
                }
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "ALTER ID");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editor_alter_id_buf)
                        .hint_text("0")
                        .desired_width(80.0)
                        .font(mono(11.0)),
                );
            });
        });

        ui.add_space(8.0);
        self.editor_v2ray_tls_section(ui, prof, false);
        ui.add_space(6.0);
        self.editor_v2ray_transport_section(ui, prof);
        ui.add_space(6.0);
        self.editor_v2ray_mux_core_section(ui, prof);
    }

    fn editor_trojan_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "trojan.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "PASSWORD");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut prof.password)
                    .password(!self.show_password)
                    .desired_width((w - 58.0).max(160.0))
                    .font(mono(11.0)),
            );
            if widgets::key_compact(
                ui,
                if self.show_password { "HIDE" } else { "SHOW" },
                Btn::Ghost,
                48.0,
                24.0,
            )
            .clicked()
            {
                self.show_password = !self.show_password;
            }
        });

        ui.add_space(8.0);
        self.editor_v2ray_tls_section(ui, prof, true);
        ui.add_space(6.0);
        self.editor_v2ray_transport_section(ui, prof);
        ui.add_space(6.0);
        self.editor_v2ray_mux_core_section(ui, prof);
    }

    fn editor_hysteria2_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "hy2.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "PASSWORD / AUTH");
        ui.add(
            egui::TextEdit::singleline(&mut prof.password)
                .password(!self.show_password)
                .desired_width(w)
                .font(mono(11.0)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "UP MBPS (0=AUTO)");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editor_hy2_up_buf)
                        .hint_text("100")
                        .desired_width(110.0)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "DOWN MBPS (0=AUTO)");
                ui.add(
                    egui::TextEdit::singleline(&mut self.editor_hy2_down_buf)
                        .hint_text("500")
                        .desired_width(110.0)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "OBFS TYPE");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.v2ray.hy2_obfs)
                        .hint_text("salamander")
                        .desired_width(110.0)
                        .font(mono(11.0)),
                );
            });
        });
        if !prof.v2ray.hy2_obfs.trim().is_empty() {
            ui.add_space(6.0);
            widgets::section_label(ui, "OBFS PASSWORD");
            ui.add(
                egui::TextEdit::singleline(&mut prof.v2ray.hy2_obfs_password)
                    .desired_width(w)
                    .font(mono(10.5)),
            );
        }
        ui.add_space(8.0);
        self.editor_v2ray_tls_section(ui, prof, false);
    }

    fn editor_tuic_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "tuic.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        widgets::section_label(ui, "UUID");
        ui.add(
            egui::TextEdit::singleline(&mut prof.v2ray.uuid)
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        widgets::section_label(ui, "PASSWORD");
        ui.add(
            egui::TextEdit::singleline(&mut prof.password)
                .password(!self.show_password)
                .desired_width(w)
                .font(mono(10.5)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "CONGESTION CONTROL");
                let cc_items = vec![
                    ("bbr".to_string(), "bbr".to_string(), OK),
                    ("cubic".to_string(), "cubic".to_string(), RX),
                    ("new_reno".to_string(), "new_reno".to_string(), MUTED),
                ];
                if let Some(p) = widgets::themed_dropdown(
                    ui,
                    "tuic_cc_dd",
                    &prof.v2ray.tuic_congestion,
                    150.0,
                    28.0,
                    OK,
                    &cc_items,
                    &prof.v2ray.tuic_congestion,
                ) {
                    prof.v2ray.tuic_congestion = p;
                }
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "UDP RELAY MODE");
                let u_items = vec![
                    ("native".to_string(), "native".to_string(), RX),
                    ("quic".to_string(), "quic".to_string(), TX),
                ];
                if let Some(p) = widgets::themed_dropdown(
                    ui,
                    "tuic_udp_dd",
                    &prof.v2ray.tuic_udp_relay_mode,
                    140.0,
                    28.0,
                    RX,
                    &u_items,
                    &prof.v2ray.tuic_udp_relay_mode,
                ) {
                    prof.v2ray.tuic_udp_relay_mode = p;
                }
            });
        });
        ui.add_space(8.0);
        self.editor_v2ray_tls_section(ui, prof, false);
    }

    fn editor_xray_raw_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        ui.label(
            RichText::new("Select or paste a single Xray outbound JSON object or full Xray config (runs via xray-core sidecar chained into sing-box).")
                .font(sans(11.5))
                .color(MUTED),
        );
        ui.add_space(4.0);
        let valid = serde_json::from_str::<serde_json::Value>(prof.v2ray.raw_json.trim()).is_ok();
        ui.horizontal(|ui| {
            widgets::section_label(ui, "XRAY OUTBOUND JSON");
            ui.add_space(6.0);
            if !prof.v2ray.raw_json.trim().is_empty() {
                widgets::badge_pill(
                    ui,
                    if valid { "VALID JSON" } else { "INVALID JSON" },
                    if valid { OK } else { DANGER },
                );
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let picking = self.editor_file_pick_rx.is_some();
                if widgets::key_compact(
                    ui,
                    if picking { "OPENING…" } else { "LOAD .JSON FILE…" },
                    Btn::Secondary,
                    0.0,
                    24.0,
                )
                .on_hover_text("Load a .json config file verbatim into this Xray Raw profile")
                .clicked()
                    && !picking
                {
                    self.editor_file_pick_raw_json = true;
                    self.editor_file_pick_rx = Some(
                        crate::platform::spawn_pick_single_config_file_dialog(
                            "Select Xray JSON Config",
                        ),
                    );
                }
            });
        });
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut prof.v2ray.raw_json)
                .desired_rows(10)
                .desired_width(ui.available_width())
                .font(mono(10.0))
                .hint_text("{\n  \"protocol\": \"vless\",\n  \"settings\": { ... }\n}"),
        );
    }

    fn editor_shadowsocks_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "ss.example.com");
        ui.add_space(6.0);
        let w = ui.available_width();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "CIPHER METHOD");
                let items: Vec<(String, String, Color32)> = SS_CIPHERS
                    .iter()
                    .map(|c| (c.to_string(), c.to_string(), WARN))
                    .collect();
                if let Some(p) = widgets::themed_dropdown(
                    ui,
                    "ss_cipher_dd",
                    &prof.ss_cipher,
                    230.0,
                    28.0,
                    WARN,
                    &items,
                    &prof.ss_cipher,
                ) {
                    prof.ss_cipher = p;
                }
            });
            ui.add_space(10.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "PASSWORD");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.password)
                        .password(!self.show_password)
                        .desired_width((w - 246.0).max(140.0))
                        .font(mono(11.0)),
                );
            });
        });
        ui.add_space(6.0);
        let plugin_sum = if prof.v2ray.ss_plugin.is_empty() {
            "none".to_string()
        } else {
            prof.v2ray.ss_plugin.clone()
        };
        let plugin_open = !prof.v2ray.ss_plugin.is_empty();
        widgets::collapsible_section(
            ui,
            "ss_plugin_sec",
            "SIP003 Plugin (Optional)",
            Some(plugin_sum.as_str()),
            plugin_open,
            |ui| {
                let half = ((ui.available_width() - 10.0) * 0.5).max(120.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        widgets::section_label(ui, "PLUGIN");
                        ui.add(
                            egui::TextEdit::singleline(&mut prof.v2ray.ss_plugin)
                                .hint_text("obfs-local / v2ray-plugin")
                                .desired_width(half)
                                .font(mono(10.5)),
                        );
                    });
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        widgets::section_label(ui, "PLUGIN OPTS");
                        ui.add(
                            egui::TextEdit::singleline(&mut prof.v2ray.ss_plugin_opts)
                                .hint_text("obfs=tls;obfs-host=example.com")
                                .desired_width(half)
                                .font(mono(10.5)),
                        );
                    });
                });
            },
        );
    }

    fn editor_proxy_fields(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        self.server_port_row(ui, prof, "127.0.0.1");
        ui.add_space(6.0);
        let half = ((ui.available_width() - 10.0) * 0.5).max(140.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "USERNAME (OPTIONAL)");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.user)
                        .desired_width(half)
                        .font(mono(11.0)),
                );
            });
            ui.add_space(8.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "PASSWORD (OPTIONAL)");
                ui.add(
                    egui::TextEdit::singleline(&mut prof.password)
                        .password(!self.show_password)
                        .desired_width(half)
                        .font(mono(11.0)),
                );
            });
        });
    }

    fn editor_v2ray_tls_section(
        &mut self,
        ui: &mut egui::Ui,
        prof: &mut Profile,
        allow_reality: bool,
    ) {
        let sum = if prof.v2ray.tls.reality_enabled {
            "REALITY"
        } else if prof.v2ray.tls.enabled {
            "TLS"
        } else {
            "NONE"
        };
        widgets::collapsible_section(
            ui,
            "v2_tls_sec",
            "TLS / Reality",
            Some(sum),
            prof.v2ray.tls.reality_enabled,
            |ui| {
                #[derive(Clone, Copy, PartialEq, Eq)]
                enum SecChoice {
                    None,
                    Tls,
                    Reality,
                }
                let mut choice = if prof.v2ray.tls.reality_enabled {
                    SecChoice::Reality
                } else if prof.v2ray.tls.enabled {
                    SecChoice::Tls
                } else {
                    SecChoice::None
                };
                if allow_reality {
                    let opts = [
                        (SecChoice::None, "NONE", MUTED),
                        (SecChoice::Tls, "TLS", RX),
                        (SecChoice::Reality, "REALITY", OK),
                    ];
                    if widgets::sliding_segmented(
                        ui,
                        "v2_sec_choice",
                        &opts,
                        &mut choice,
                        26.0,
                        9.5,
                        false,
                    ) {
                        prof.v2ray.tls.enabled = choice != SecChoice::None;
                        prof.v2ray.tls.reality_enabled = choice == SecChoice::Reality;
                    }
                } else {
                    let opts = [(SecChoice::None, "NONE", MUTED), (SecChoice::Tls, "TLS", RX)];
                    if widgets::sliding_segmented(
                        ui,
                        "v2_sec_choice_2",
                        &opts,
                        &mut choice,
                        26.0,
                        9.5,
                        false,
                    ) {
                        prof.v2ray.tls.enabled = choice != SecChoice::None;
                        prof.v2ray.tls.reality_enabled = false;
                    }
                }

                if prof.v2ray.tls.enabled || prof.v2ray.tls.reality_enabled {
                    ui.add_space(6.0);
                    let half = ((ui.available_width() - 10.0) * 0.5).max(140.0);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            widgets::section_label(ui, "SERVER NAME (SNI)");
                            ui.add(
                                egui::TextEdit::singleline(&mut prof.v2ray.tls.server_name)
                                    .hint_text("www.microsoft.com")
                                    .desired_width(half)
                                    .font(mono(10.5)),
                            );
                        });
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            widgets::section_label(ui, "UTLS FINGERPRINT");
                            let fp_items: Vec<(String, String, Color32)> = UTLS_FPS
                                .iter()
                                .map(|f| {
                                    (
                                        f.to_string(),
                                        if f.is_empty() {
                                            "disabled".to_string()
                                        } else {
                                            f.to_string()
                                        },
                                        RX,
                                    )
                                })
                                .collect();
                            let lbl = if prof.v2ray.tls.utls_fingerprint.is_empty() {
                                "disabled"
                            } else {
                                prof.v2ray.tls.utls_fingerprint.as_str()
                            };
                            if let Some(p) = widgets::themed_dropdown(
                                ui,
                                "utls_fp_dd",
                                lbl,
                                half,
                                26.0,
                                RX,
                                &fp_items,
                                &prof.v2ray.tls.utls_fingerprint,
                            ) {
                                prof.v2ray.tls.utls_fingerprint = p;
                            }
                        });
                    });

                    ui.add_space(6.0);
                    widgets::section_label(ui, "ALPN (COMMA-SEPARATED)");
                    ui.add(
                        egui::TextEdit::singleline(&mut prof.v2ray.tls.alpn)
                            .hint_text("h2,http/1.1")
                            .desired_width(ui.available_width())
                            .font(mono(10.5)),
                    );

                    if prof.v2ray.tls.reality_enabled {
                        ui.add_space(6.0);
                        widgets::section_label(ui, "REALITY PUBLIC KEY (PBK)");
                        ui.add(
                            egui::TextEdit::singleline(&mut prof.v2ray.tls.reality_public_key)
                                .desired_width(ui.available_width())
                                .font(mono(10.0)),
                        );
                        ui.add_space(6.0);
                        widgets::section_label(ui, "SHORT ID (SID)");
                        ui.add(
                            egui::TextEdit::singleline(&mut prof.v2ray.tls.reality_short_id)
                                .desired_width(half)
                                .font(mono(10.5)),
                        );
                    } else {
                        ui.add_space(4.0);
                        widgets::checkbox(
                            ui,
                            &mut prof.v2ray.tls.insecure,
                            "Allow insecure TLS certificate",
                        );
                    }
                }
            },
        );
    }

    fn editor_v2ray_transport_section(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        let sum = prof.v2ray.transport.kind.label();
        widgets::collapsible_section(
            ui,
            "v2_transport_sec",
            "Transport",
            Some(sum),
            prof.v2ray.transport.kind != TransportKind::Tcp,
            |ui| {
                let opts: Vec<(TransportKind, &'static str, Color32)> = TransportKind::ALL
                    .iter()
                    .copied()
                    .map(|k| {
                        (
                            k,
                            k.label(),
                            if k == TransportKind::Xhttp { TX } else { RX },
                        )
                    })
                    .collect();
                widgets::sliding_segmented(
                    ui,
                    "v2_transport_kind",
                    &opts,
                    &mut prof.v2ray.transport.kind,
                    26.0,
                    9.0,
                    true,
                );
                if prof.v2ray.transport.kind == TransportKind::Xhttp {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Note: XHTTP automatically routes through the xray-core sidecar.")
                            .font(mono(9.5))
                            .color(TX),
                    );
                }

                match prof.v2ray.transport.kind {
                    TransportKind::Tcp => {}
                    TransportKind::Ws
                    | TransportKind::HttpUpgrade
                    | TransportKind::Http
                    | TransportKind::Xhttp => {
                        ui.add_space(6.0);
                        let half = ((ui.available_width() - 10.0) * 0.5).max(140.0);
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                widgets::section_label(ui, "PATH");
                                ui.add(
                                    egui::TextEdit::singleline(&mut prof.v2ray.transport.path)
                                        .hint_text("/")
                                        .desired_width(half)
                                        .font(mono(10.5)),
                                );
                            });
                            ui.add_space(8.0);
                            ui.vertical(|ui| {
                                widgets::section_label(ui, "HOST HEADER");
                                ui.add(
                                    egui::TextEdit::singleline(&mut prof.v2ray.transport.host)
                                        .hint_text("cdn.example.com")
                                        .desired_width(half)
                                        .font(mono(10.5)),
                                );
                            });
                        });
                        if prof.v2ray.transport.kind == TransportKind::Xhttp {
                            ui.add_space(6.0);
                            widgets::section_label(ui, "XHTTP MODE");
                            ui.add(
                                egui::TextEdit::singleline(&mut prof.v2ray.transport.xhttp_mode)
                                    .hint_text("auto / packet-up / stream-up")
                                    .desired_width(200.0)
                                    .font(mono(10.5)),
                            );
                        }
                    }
                    TransportKind::Grpc => {
                        ui.add_space(6.0);
                        widgets::section_label(ui, "GRPC SERVICE NAME");
                        ui.add(
                            egui::TextEdit::singleline(&mut prof.v2ray.transport.service_name)
                                .hint_text("grpc-service")
                                .desired_width(ui.available_width())
                                .font(mono(10.5)),
                        );
                    }
                }
            },
        );
    }

    fn editor_v2ray_mux_core_section(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        let sum = if prof.v2ray.mux.enabled {
            "MUX ON"
        } else {
            prof.v2ray.engine_preference.label()
        };
        widgets::collapsible_section(
            ui,
            "v2_mux_sec",
            "Core Engine & Multiplex",
            Some(sum),
            false,
            |ui| {
                widgets::section_label(ui, "BACKEND CORE ENGINE");
                ui.add_space(4.0);
                let core_opts: Vec<(CoreEnginePreference, &'static str, Color32)> =
                    CoreEnginePreference::ALL
                        .iter()
                        .copied()
                        .map(|c| {
                            (
                                c,
                                c.label(),
                                if c == CoreEnginePreference::XrayCore {
                                    TX
                                } else {
                                    RX
                                },
                            )
                        })
                        .collect();
                widgets::sliding_segmented(
                    ui,
                    "v2_core_pref",
                    &core_opts,
                    &mut prof.v2ray.engine_preference,
                    26.0,
                    9.5,
                    false,
                );
                ui.add_space(8.0);
                widgets::checkbox(
                    ui,
                    &mut prof.v2ray.mux.enabled,
                    "Enable sing-box Multiplex (smux / h2mux)",
                );
                if prof.v2ray.mux.enabled {
                    ui.add_space(4.0);
                    widgets::checkbox(ui, &mut prof.v2ray.mux.padding, "Enable Mux Padding");
                }
            },
        );
    }

    fn editor_dns_tab(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        widgets::section_label(ui, "DNS PROVIDER PRESET");
        ui.add_space(4.0);
        let dns_items: Vec<(DnsMode, String, Color32)> = DnsMode::ALL
            .iter()
            .copied()
            .map(|m| (m, m.label().to_string(), if m == DnsMode::Auto { PRIMARY } else { RX }))
            .collect();
        if let Some(p) = widgets::themed_dropdown(
            ui,
            "editor_dns_mode_dd",
            prof.dns.mode.label(),
            280.0,
            28.0,
            RX,
            &dns_items,
            &prof.dns.mode,
        ) {
            prof.dns.mode = p;
        }

        if prof.dns.mode != DnsMode::Auto && prof.dns.mode != DnsMode::System {
            ui.add_space(8.0);
            widgets::section_label(ui, "DNS PROTOCOL");
            ui.add_space(4.0);
            let proto_opts: Vec<(DnsProtocol, &'static str, Color32)> = DnsProtocol::ALL
                .iter()
                .copied()
                .map(|p| (p, p.label(), RX))
                .collect();
            widgets::sliding_segmented(
                ui,
                "editor_dns_proto",
                &proto_opts,
                &mut prof.dns.protocol,
                26.0,
                9.5,
                false,
            );
        }

        if prof.dns.mode == DnsMode::Custom {
            ui.add_space(8.0);
            let w = ui.available_width();
            widgets::section_label(ui, "PRIMARY DNS IP / HOST");
            ui.add(
                egui::TextEdit::singleline(&mut prof.dns.primary)
                    .hint_text("1.1.1.1 or https://dns.quad9.net/dns-query")
                    .desired_width(w)
                    .font(mono(10.5)),
            );
            ui.add_space(6.0);
            widgets::section_label(ui, "SECONDARY DNS (OPTIONAL)");
            ui.add(
                egui::TextEdit::singleline(&mut prof.dns.secondary)
                    .hint_text("1.0.0.1")
                    .desired_width(w)
                    .font(mono(10.5)),
            );
        }

        ui.add_space(8.0);
        widgets::section_label(ui, "BOOTSTRAP DNS IP");
        ui.add(
            egui::TextEdit::singleline(&mut prof.dns.bootstrap)
                .hint_text("1.1.1.1")
                .desired_width(180.0)
                .font(mono(10.5)),
        );
        ui.add_space(8.0);
        widgets::checkbox(
            ui,
            &mut prof.dns.prevent_leaks,
            "Force DNS queries through the VPN tunnel (DNS leak protection)",
        );
        widgets::checkbox(
            ui,
            &mut prof.dns.block_ipv6_leaks,
            "Prevent IPv6 DNS leaks (prefer IPv4)",
        );
    }

    fn editor_split_tab(&mut self, ui: &mut egui::Ui, prof: &mut Profile) {
        widgets::section_label(ui, "SPLIT TUNNEL MODE");
        ui.add_space(4.0);
        let opts = [
            (SplitMode::AllVpn, "ALL TRAFFIC VIA VPN", PRIMARY),
            (SplitMode::BypassSelected, "BYPASS LISTED", WARN),
            (SplitMode::OnlySelected, "ONLY LISTED VIA VPN", RX),
        ];
        widgets::sliding_segmented(
            ui,
            "editor_split_mode",
            &opts,
            &mut prof.split_tunnel.mode,
            28.0,
            9.5,
            true,
        );
        ui.add_space(6.0);
        widgets::checkbox(
            ui,
            &mut prof.split_tunnel.bypass_lan,
            "Bypass Private LAN subnets (192.168.x.x, 10.x.x.x, localhost)",
        );

        ui.add_space(8.0);
        widgets::section_label(ui, "GEO RULE-SETS (SING-BOX .SRS)");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for (tag, desc) in GEO_PRESETS {
                let active = prof.split_tunnel.geo_rulesets.iter().any(|t| t == tag);
                let resp = widgets::clickable_badge_pill(
                    ui,
                    &format!("{} {tag}", if active { "✓" } else { "+" }),
                    if active { OK } else { MUTED },
                )
                .on_hover_text(desc);
                if resp.clicked() || resp.changed() {
                    if active {
                        prof.split_tunnel.geo_rulesets.retain(|t| t != tag);
                    } else {
                        prof.split_tunnel.geo_rulesets.push(tag.to_string());
                    }
                }
            }
        });

        ui.add_space(8.0);
        let half = ((ui.available_width() - 12.0) * 0.5).max(160.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "DOMAINS (ONE PER LINE)");
                ui.add(
                    egui::TextEdit::multiline(&mut self.editor_split_domains)
                        .desired_rows(6)
                        .desired_width(half)
                        .font(mono(10.0))
                        .hint_text("example.com\n*.local"),
                );
            });
            ui.add_space(8.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "IP / CIDRS (ONE PER LINE)");
                ui.add(
                    egui::TextEdit::multiline(&mut self.editor_split_cidrs)
                        .desired_rows(6)
                        .desired_width(half)
                        .font(mono(10.0))
                        .hint_text("10.0.0.0/8\n192.168.1.0/24"),
                );
            });
        });
    }

    fn editor_adblock_tab(
        &mut self,
        ui: &mut egui::Ui,
        prof: &mut Profile,
        do_update_lists: &mut bool,
    ) {
        let (blocked, rules, files, last_upd) = self.orchestrator.adblock.stats();
        ui.horizontal_wrapped(|ui| {
            if widgets::checkbox(ui, &mut prof.adblock.enabled, "Enable DNS Ad & Tracker Blocker")
                .changed()
            {
                if prof.adblock.enabled && prof.adblock.level == AdblockLevel::Off {
                    prof.adblock.level = AdblockLevel::Standard;
                } else if !prof.adblock.enabled {
                    prof.adblock.level = AdblockLevel::Off;
                }
            }
            ui.add_space(10.0);
            if widgets::key(ui, "UPDATE LISTS", Btn::Secondary).clicked() {
                *do_update_lists = true;
            }
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "{rules} compiled rules ({files} lists) · {blocked} blocked this session · last update: {}",
                last_upd.as_deref().unwrap_or("never")
            ))
            .font(mono(9.5))
            .color(DIM),
        );

        ui.add_space(8.0);
        widgets::section_label(ui, "FILTER LEVEL");
        ui.add_space(4.0);
        let lvl_opts = [
            (AdblockLevel::Off, "OFF", MUTED),
            (AdblockLevel::Standard, "STANDARD (ADS + TRACKERS)", OK),
            (AdblockLevel::Strict, "STRICT (+ MALWARE + TELEMETRY)", TX),
        ];
        if widgets::sliding_segmented(
            ui,
            "editor_ab_level",
            &lvl_opts,
            &mut prof.adblock.level,
            28.0,
            9.5,
            true,
        ) {
            prof.adblock.enabled = prof.adblock.level != AdblockLevel::Off;
        }

        ui.add_space(8.0);
        widgets::section_label(ui, "CUSTOM FILTER LIST URLS (ONE PER LINE)");
        ui.add(
            egui::TextEdit::multiline(&mut self.editor_ab_lists)
                .desired_rows(3)
                .desired_width(ui.available_width())
                .font(mono(10.0))
                .hint_text("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        );

        ui.add_space(8.0);
        let half = ((ui.available_width() - 12.0) * 0.5).max(160.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_label(ui, "ALLOWLIST (NEVER BLOCK)");
                ui.add(
                    egui::TextEdit::multiline(&mut self.editor_ab_allow)
                        .desired_rows(5)
                        .desired_width(half)
                        .font(mono(10.0))
                        .hint_text("analytics.mycompany.com"),
                );
            });
            ui.add_space(8.0);
            ui.vertical(|ui| {
                widgets::section_label(ui, "DENYLIST (ALWAYS BLOCK)");
                ui.add(
                    egui::TextEdit::multiline(&mut self.editor_ab_deny)
                        .desired_rows(5)
                        .desired_width(half)
                        .font(mono(10.0))
                        .hint_text("ads.example.com"),
                );
            });
        });
    }

    fn editor_app_rules_tab(
        &mut self,
        ui: &mut egui::Ui,
        prof: &mut Profile,
        open_app_rule_cfg: &mut Option<String>,
    ) {
        if self.orchestrator.multi_profile_mode {
            ui.label(
                RichText::new(
                    "Multi-Profile Mode uses the unified Routing Matrix (in Settings -> Routing Matrix and inline in Live Applications). Per-profile rules below apply in Single-Profile Mode.",
                )
                .font(sans(11.5))
                .color(RX),
            );
            ui.add_space(6.0);
        }

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_rule_exe)
                    .hint_text("Executable name, e.g. chrome.exe")
                    .desired_width((ui.available_width() - 110.0).max(180.0))
                    .font(mono(10.5)),
            );
            if widgets::key(ui, "+ ADD RULE", Btn::Secondary).clicked() {
                let key = policy::normalize_app_key(&self.new_rule_exe);
                if !key.is_empty() && !policy::is_internal_vpn_process(&key) {
                    if !prof.app_rules.contains_key(&key) {
                        prof.set_app_policy(
                            &key,
                            policy::AppPolicy {
                                route: policy::AppRouteAction::Direct,
                                ..Default::default()
                            },
                        );
                    }
                    *open_app_rule_cfg = Some(key);
                    self.new_rule_exe.clear();
                }
            }
        });

        ui.add_space(8.0);
        if prof.app_rules.is_empty() {
            ui.label(
                RichText::new("No per-profile application rules configured.")
                    .font(sans(11.5))
                    .color(MUTED),
            );
        } else {
            let mut to_remove: Option<String> = None;
            let keys: Vec<String> = prof.app_rules.keys().cloned().collect();
            for exe in keys {
                let Some(pol) = prof.app_rules.get(&exe) else {
                    continue;
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&exe).font(mono(10.5)).color(TEXT));
                    for (txt, kind) in pol.status_badges() {
                        widgets::badge_pill(ui, &txt, widgets::badge_color(kind));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::key_compact(ui, "REMOVE", Btn::Ghost, 58.0, 22.0).clicked() {
                            to_remove = Some(exe.clone());
                        }
                        if widgets::key_compact(ui, "EDIT", Btn::Secondary, 48.0, 22.0).clicked() {
                            *open_app_rule_cfg = Some(exe.clone());
                        }
                    });
                });
            }
            if let Some(rm) = to_remove {
                prof.remove_app_policy(&rm);
            }
        }
    }
}
